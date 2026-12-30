/* VAULT - pages/logs.js
   Logs page: device activity log with search, filters and CSV export, plus the administrative audit trail.
   Loaded by presentation/templates/base.html on every screen; all scripts share one global scope (see core/helpers.js). */

/* ---- Device activity & backup audit log ---- */
let logData=[],logSum=null,logPage=null,logSeq=0;
const logParams=()=>new URLSearchParams({status:$("#logStatus")?.value||"ALL",period:$("#logPeriod")?.value||"ALL",q:($("#logSearch")?.value||"").trim()});
async function fetchLogs(){
  const seq=++logSeq,p=logParams();
  $("#logExport").disabled=true;
  try{
    const [data,sum]=await Promise.all([api(`/api/logs?${p}&${pageParams("logs")}`),api(`/api/logs/summary?${p}`)]);
    if(seq!==logSeq)return;
    logData=data.rows||data;logPage=data.pagination;logSum=sum;
    renderLogs();
    $("#logExport").disabled=!logData.length;
  }catch(e){
    if(seq!==logSeq)return;
    logData=[];logSum=null;
    $("#logKpis").replaceChildren();
    $("#logResultCount").textContent="";
    $("#logList").innerHTML=errorState("Could not load the activity log",e);
  }
}
async function loadLogs(){await fetchLogs();await loadAudit()}
let auditRows=null,auditPage=null,auditPartial=false,auditSeq=0,lastFullAudit="";
async function loadAudit(){
  const panel=$("#auditPanel");
  if(!panel||!document.body.classList.contains("r-admin"))return;
  const seq=++auditSeq,coverage=$("#auditCoverage");
  try{
    const page=await api("/api/audit?coverage=1&"+pageParams("audit"));
    if(seq!==auditSeq)return;
    auditRows=page.rows;auditPage=page.pagination;
    auditPartial=page.partial;
    const messages=[];
    if(auditPartial){
      messages.push("Showing VAULT changes only. RADIUS history is unavailable.");
      if(lastFullAudit)messages.push("Last successful refresh of both sources at "+lastFullAudit+".");
    }else lastFullAudit=new Date().toLocaleString();
    if(page.truncated)messages.push(`Only the newest ${page.limit} available changes are shown.`);
    coverage.textContent=messages.join(" ");
    coverage.hidden=!messages.length;
    renderAudit();
  }catch(e){
    if(seq!==auditSeq)return;
    auditRows=null;
    coverage.hidden=true;
    $("#auditList").innerHTML=errorState("Could not load the audit trail",e);
  }
}
function renderAudit(){
  const host=$("#auditList");if(!host||!auditRows)return;
  if(!auditRows.length){host.innerHTML=`<div class="empty">${auditPartial?"No VAULT changes to show.":"No audit events recorded yet."}</div>`;return}
  const rows=auditRows,bar=serverBar("audit",auditPage);
  host.innerHTML=`<div class="tbl"><table><thead><tr><th>Time</th><th>User</th><th>Action</th><th>Device / target</th><th>Details</th><th class="ctr">Source IP</th></tr></thead><tbody>`+
    rows.map(r=>`<tr><td class="when m">${esc(r.ts?fmtBdDateTime(r.ts,true):"-")}</td><td><strong>${esc(r.username||"System")}</strong></td><td>${r.area==="RADIUS"?'<span class="pill area-tag area-radius">RADIUS</span>':'<span class="pill area-tag area-panel">VAULT</span>'}${esc((r.action||"-").replace(/^radius\./,""))}</td><td>${esc(r.target||"-")}</td><td class="log-message">${esc(r.detail||"-")}</td><td class="m ctr">${esc(r.remote_addr||"-")}</td></tr>`).join("")+
    `</tbody></table></div>`+bar;
}
$("#auditRefresh")?.addEventListener("click",loadAudit);
function logFiltered(){return logData}      /* already filtered by the server (status, period, search) */
function renderLogKpis(){
  const s=logSum||{today:0,saved:0,unchanged:0,failed:0};
  morph($("#logKpis"),[["Events today",s.today,"Matching the filters"],["Saved configurations",s.saved,"Changed: new version stored"],["Unchanged",s.unchanged,"Same as last version, no file"],["Failed backups",s.failed,"Unreachable, login refused or command error"]].map((x,i)=>`<div class="kpi"><span>${x[0]}</span><strong class="${i===3&&x[1]?"bad":""}">${Number(x[1]).toLocaleString("en-US")}</strong><small>${x[2]}</small></div>`).join(""));
}
/* shown when a log entry was stored without its own message */
const LOG_DEFAULT={
  SUCCESS:"Configuration saved: a change was detected and a new version was stored.",
  UNCHANGED:"Configuration checked: nothing changed since the last saved version, so no new file was needed.",
  FAILED:"Backup failed without a recorded reason. Check that the device is reachable and its login details are correct."
};
function renderLogs(){
  const filtered=logFiltered();renderLogKpis();
  const total=logPage?.total??logSum?.total??filtered.length;
  $("#logResultCount").textContent=`${total.toLocaleString("en-US")} matching events`;
  const l=filtered,bar=serverBar("logs",logPage);
  $("#logList").innerHTML=filtered.length?`<div class="tbl log-table"><table><thead><tr><th>Timestamp</th><th>Device</th><th class="ctr">Management IP</th><th class="ctr">Result</th><th>Event details</th></tr></thead><tbody>`+
  l.map(r=>`<tr class="lg-${esc(r.status||"NONE")}"><td class="m lg-ts">${esc(r.ts?fmtBdDateTime(r.ts,true):"-")}</td><td class="lg-dev"><strong>${esc(r.name||"Unnamed device")}</strong></td><td class="m lg-ip ctr">${esc(r.ip||"-")}</td><td class="lg-res ctr">${pill(r.status)}</td><td class="log-message">${esc(r.message?backupMessage(r.message):LOG_DEFAULT[r.status]||"No details were recorded for this event.")}</td></tr>`).join("")+`</tbody></table></div>`+bar:`<div class="empty"><b>${logParams().get("q")||logParams().get("status")!=="ALL"||logParams().get("period")!=="ALL"?"No matching events":"No activity recorded yet"}</b>${logParams().get("q")||logParams().get("status")!=="ALL"||logParams().get("period")!=="ALL"?"Try changing the search or filters.":"Backup and device activity will appear here when events are recorded."}</div>`;
}
let logDebounce=0;
["logSearch","logStatus","logPeriod"].forEach(id=>document.getElementById(id)?.addEventListener(id==="logSearch"?"input":"change",()=>{
  // Invalidate the old request immediately, including during the search debounce.
  ++logSeq;
  $("#logExport").disabled=true;
  PAGES.logs=1;
  clearTimeout(logDebounce);
  logDebounce=setTimeout(fetchLogs,id==="logSearch"?350:0);
}));
document.getElementById("logRefresh")?.addEventListener("click",fetchLogs);
document.getElementById("logExport")?.addEventListener("click",()=>{
  const link=document.createElement("a");
  link.href="/api/logs?"+logParams()+"&format=csv";
  link.click();
});
