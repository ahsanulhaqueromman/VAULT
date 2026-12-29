/* Session Log. A report is frozen at one point in time. All tabs, search, nested
   sessions and command pages query the same report until Refresh or a period change. */
let cmdT=0,cmdData=null,cmdSess=null,cmdTab="session",cmdSeq=0,cmdReportId=null,cmdScope="",cmdJumped="";
const CMD_VIEW={
  session:{title:"Session history",help:"Open a session to see its commands. Times shown in BDT.",noun:"session"},
  command_sessions:{title:"Sessions with matching commands",help:"Open a session for its full log. Matching commands are highlighted. Exports contain only the matches.",noun:"session"},
  device:{title:"Sessions by device",help:"Open a device to see who signed in.",noun:"device"},
  user:{title:"Sessions by user",help:"Open a user to see their devices and sessions.",noun:"user"}};
const cmdPer=d=>(d&&d.period&&d.period.label)||"";
const CMD_STATUS={unmatched:["Unmatched","k-command"],active:["Active","UP"],closed:["Logged out","k-logout"],"no-logout":["No logout","k-command"],failed:["Failed login","k-fail"]};
const CMD_IC={
  user:'<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="8" r="4"/><path d="M4 21c0-4 4-6 8-6s8 2 8 6"/></svg>',
  device:'<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="13" width="20" height="8" rx="2"/><path d="M6 17h.01M10 17h.01M12 13V8m-4 0h8M9 4h6"/></svg>'};
const cmdHours=()=>periodQuery("#cmdHours");
const cmdSearch=()=>$("#cmdSQ").value.trim();
const cmdFromHash=()=>{const m=/^#(user|device|session)=(.+)$/.exec(location.hash);try{return m?{kind:m[1],key:decodeURIComponent(m[2])}:null}catch(e){return null}};
const cmdDur=s=>{if(s==null)return "-";if(s<60)return `${s} s`;if(s<3600)return `${Math.round(s/60)} min`;const h=Math.floor(s/3600),m=Math.round(s%3600/60);return m?`${h} h ${m} min`:`${h} h`};
const cmdDevice=(name,ip)=>`<span class="dn">${esc(name||ip)}</span>${name?`<span class="sub m">${esc(ip)}</span>`:""}`;
const cmdPlural=(n,w)=>`${fmtNum(n)} ${w}${n===1?"":"s"}`;
const cmdPill=st=>{const [label,cls]=CMD_STATUS[st]||[st,""];return `<span class="pill ${cls}">${esc(label)}</span>`};
const cmdDate=s=>esc(fmtBdDateTime(s).split(", ")[0]);
const cmdTimestamp=s=>`${cmdDate(s)} <time>${esc(bdClock(s,true))}</time>`;
// The command history shortcut inside a session has its own user/device scope.
let cmdScopeFilters=null;
const cmdHistory=()=>cmdTab==="session"&&cmdScopeFilters!==null;
const cmdGroup=()=>cmdHistory()?"command_sessions":cmdTab;
const cmdFilter=()=>$("#cmdSFilter input:checked").value;
const cmdParams=()=>({...cmdHours(),...(cmdHistory()?cmdScopeFilters:{}),q:cmdSearch(),
  filter:cmdHistory()?$("#cmdHistoryFilter").value:cmdFilter()});
function cmdExitHistory(){cmdScopeFilters=null}
const cmdReportApi=params=>api("/api/radius/commands/report?"+new URLSearchParams(params));
const cmdLoading=label=>`<div class="loading-block" role="status"><span class="spin"></span>${label}</div>`;

async function loadCommands({refresh=false}={}){
  clearTimeout(cmdT);
  const seq=++cmdSeq,scope=JSON.stringify(cmdHours()),list=$("#cmdSessList");
  const jump=location.hash!==cmdJumped?cmdFromHash():null;
  if(jump){cmdExitHistory();cmdTab=jump.kind;cmdJumped=location.hash}
  if(scope!==cmdScope||refresh){cmdReportId=null;cmdScope=scope}
  // Reset a focused inspector before switching report views, so the old row
  // cannot hide controls or steal focus while the next report loads.
  list.querySelectorAll(":scope > .cmd-visit[open]").forEach(card=>{card.open=false});
  renderCmdView();
  list.setAttribute("aria-busy","true");
  $("#cmdSCount").textContent="Loading…";
  $("#cmdCsv").disabled=$("#cmdPdf").disabled=true;
  const params={...cmdParams(),group:cmdGroup(),page:PAGES.cmdSess,size:SIZES.cmdSess};
  if(jump)params.focus=jump.key;
  if(cmdReportId)params.report=cmdReportId;
  else if(refresh)params.refresh=1;
  // Receiver status and sender counts are independent of the report and search.
  if(refresh||(!cmdData&&!cmdReceiverSeq))loadCmdReceiver();
  try{
    let data;
    try{data=await cmdReportApi(params)}
    catch(e){
      if(e.status!==404||!params.report||seq!==cmdSeq)throw e;
      delete params.report;
      data=await cmdReportApi(params);
    }
    for(let polls=0;data.state!=="ready";polls++){
      if(seq!==cmdSeq)return;
      if(data.state==="failed")throw new Error("The session report could not be prepared. Refresh to retry.");
      if(polls===0){
        $("#cmdFreshness").textContent="Preparing session history…";
        list.innerHTML=cmdLoading("Matching device activity with logins…");
      }
      if(polls>=100)throw new Error("The report is still pending. Check the background worker and retry.");
      await new Promise(resolve=>setTimeout(resolve,Math.min(500+polls*500,5000)));
      if(seq!==cmdSeq)return;
      data=await cmdReportApi({...params,report:data.report});
    }
    if(seq!==cmdSeq)return;
    cmdSess=data;cmdReportId=data.report;PAGES.cmdSess=data.page;
    renderCmdKpis();renderCmdSessions(jump);
    $("#cmdCoverage").innerHTML=cmdCoverageNote(data);
    $("#cmdFreshness").textContent="Updated "+new Date(data.as_of||Date.now()).toLocaleTimeString("en-GB",
      {timeZone:"Asia/Dhaka",hour:"2-digit",minute:"2-digit",second:"2-digit",hour12:true});
    $("#cmdCsv").disabled=$("#cmdPdf").disabled=!data.total;
  }catch(e){
    if(seq!==cmdSeq)return;
    list.innerHTML=errorState("Could not load the session log",e);
    $("#cmdSCount").textContent=$("#cmdKpis").innerHTML=$("#cmdCoverage").innerHTML="";
    $("#cmdFreshness").textContent="Use Refresh to retry.";
    cmdReportId=null;cmdJumped="";
  }finally{
    if(seq===cmdSeq)list.removeAttribute("aria-busy");
  }
}
let cmdReceiverSeq=0;
async function loadCmdReceiver(){
  const seq=++cmdReceiverSeq;
  try{
    const data=await api("/api/radius/commands?"+new URLSearchParams({receiver_only:1,page:PAGES.cmdSources,size:SIZES.cmdSources}));
    if(seq!==cmdReceiverSeq)return;
    cmdData=data;PAGES.cmdSources=data.pagination?.page||1;renderCmdStatus();renderCmdSources();
  }catch(e){
    if(seq===cmdReceiverSeq)$("#cmdStatus").innerHTML=errorState("Receiver status unavailable",e);
  }
}
function renderCmdView(){
  const v=CMD_VIEW[cmdGroup()];
  const scope=$("#cmdActionScope");
  scope.innerHTML=cmdHistory()?Object.entries(cmdScopeFilters).map(([key,value])=>
    `<button class="b" type="button" data-remove="${key}" aria-label="Remove ${key} filter"><b>${key==="user"?"User":"Device"}</b> ${esc(value)} <span aria-hidden="true">×</span></button>`).join(""):"";
  $("#cmdSFilter").hidden=cmdHistory();
  $("#cmdBack").hidden=!cmdHistory();
  $("#cmdHistoryFilter").hidden=!cmdHistory();
  $("#cmdSessTitle").textContent=v.title;
  const filterHelp={
    changes:"Open a session to review its configuration commands. Times shown in BDT.",
    active:"These sessions were active at the last refresh. Times shown in BDT.",
    risky:"Open a session to review commands marked Risky. Times shown in BDT."
  };
  $("#cmdSessHelp").textContent=cmdGroup()==="session" ? filterHelp[cmdFilter()]||v.help : v.help;
  $("#cmdTabs").querySelectorAll("[data-cmd-tab]").forEach(b=>{const on=b.dataset.cmdTab===cmdTab;b.classList.toggle("on",on);b.setAttribute("aria-selected",on);b.tabIndex=on?0:-1});
}

/* a warning note: what happened, a "What to do" button that opens the steps, and (when the note can be
   cleared) a Dismiss button under the steps, to click once they are done */
function cmdNote(title,text,steps,dismiss){
  return `<div class="rad-note"><b>${title}</b> ${text}<details class="rad-help"><summary class="b rad-act">What to do</summary>
    <ol>${steps.map(s=>`<li>${s}</li>`).join("")}</ol>
    ${dismiss?`<div class="rad-acts"><button class="b rad-act" type="button" data-cmd-dismiss="${dismiss}">Done, dismiss</button></div>`
             :`<p class="rad-help-end">This note goes away by itself once it is fixed.</p>`}</details></div>`;
}
const CMD_DISMISSED={rejected:"It comes back only if a device that is not in NAS sends again.",
                     dropped:"It comes back if more messages are dropped."};
/* Report source failures separately from normal pagination. */
function cmdCoverageNote(data){
  if(!data)return "";
  if(!data.coverage)return "";
  if(data.coverage.complete)return "";
  return `<div class="rad-note cmd-coverage"><b>Partial session history.</b> ${esc((data.coverage.unavailable||[]).join(", ")||"One or more sources could not be fully read.")} Refresh after the source is available.</div>`;
}
function renderCmdStatus(){
  const r=cmdData.receiver||{},box=$("#cmdStatus");
  const notes=[],setup=`<a href="${esc(PAGE_URL["radius-setup"]||"/radius/setup")}">Device Setup</a>`;
  if(!r.seen)notes.push(cmdNote("The syslog receiver is not installed yet.","It listens for the devices' logs on TCP and UDP 514.",[
    "Ask the server administrator to enable the VAULT syslog receiver.",
    `Turn on command logging on each device: ${setup}, step "Command logging".`]));
  else if(!r.running)notes.push(cmdNote("The syslog receiver is not running",
    `${r.heartbeat?`(last seen ${esc(fmtWhen(r.heartbeat).replace(/<[^>]+>/g," ").replace(/\s+/g," ").trim())}). `:""}Logs that arrive now are lost.`,[
    "Ask the server administrator to check the receiver logs and restart the service.",
    "Confirm that new device events appear in the Session Log."]));
  else if(!(cmdData.sources||[]).length)notes.push(cmdNote("Waiting for the first device.",`The log receiver is ready, but no device has sent a log yet.`,[
    `Add the device to NAS: only devices in NAS are accepted.`,
    `Turn on command logging on it: ${setup}, step "Command logging".`]));
  if(r.rejected){
    const ip=r.rejected_last_ip,add=ip&&PAGE_URL["radius-nas"]?` <a class="b rad-act" href="${esc(PAGE_URL["radius-nas"]+"?add="+encodeURIComponent(ip))}">Add ${esc(ip)} to NAS</a>`:"";
    notes.push(cmdNote(`${fmtNum(r.rejected)} log message${r.rejected===1?" was":"s were"} ignored`,
      `because the sender is not in NAS${ip?` (last one from <span class="m">${esc(ip)}</span>)`:""}.`,[
      `If ${ip?`<span class="m">${esc(ip)}</span>`:"the sender"} is one of your devices, add that address to NAS (often its loopback or management interface).${add}`,
      `If it is an old address the device no longer sends from, or not your device, nothing has to change.`,
      `Then dismiss this note.`],"rejected"));
  }
  if(r.dropped)notes.push(cmdNote(`${fmtNum(r.dropped)} message${r.dropped===1?" was":"s were"} dropped`,"because a device or the receiver exceeded its processing capacity, the database backlog filled, or a UDP copy was suppressed.",[
    "Check database availability, transport and receiver load; tune DBMS_SYSLOG_RATE_PER_SECOND only within available capacity.",
    `Then dismiss this note.`],"dropped"));
  box.innerHTML=notes.join("");
  box.querySelectorAll("[data-cmd-dismiss]").forEach(b=>b.onclick=async()=>{
    const note=b.dataset.cmdDismiss;b.disabled=true;
    try{await api(`/api/radius/commands/notes/${note}/dismiss`,J("POST",{}));cmdData.receiver[note]=0;renderCmdStatus();toast(CMD_DISMISSED[note],{title:"Note dismissed"})}
    catch(e){b.disabled=false;toast(e.message,{type:"error"})}
  });
}
const cmdModeCount=s=>Math.max(0,Math.min(Number(s.mode_commands||0),Number(s.commands||0)));
const cmdModeSummary=s=>{
  const mode=cmdModeCount(s),view=Number(s.commands||0)-mode;
  return [view?fmtNum(view)+" view":"",mode?fmtNum(mode)+" mode":""].filter(Boolean).join(" · ")||"0 view / mode";
};
function renderCmdKpis(){
  const t=cmdSess.totals;
  if(cmdHistory())return radKpis("#cmdKpis",[
    ["Commands",t.events,cmdPlural(t.sessions,"session"),"","ki-term"],
    ["Users",t.users,`On ${cmdPlural(t.devices,"device")}`,"","ki-users"],
    ["Risky commands",t.risky,"Flagged for review",t.risky?"warn":"","ki-diff"],
    ["Failed commands",t.failures,"Reported by devices",t.failures?"warn":"","ki-cmd"]]);
  radKpis("#cmdKpis",[
    ["Sessions",t.sessions,t.active?`${fmtNum(t.active)} active now`:cmdPer(cmdSess),"g","ki-term"],
    ["Config commands",t.changes||0,t.failures?cmdPlural(t.failures,"failed command")+" overall":"Configuration activity",t.changes?"warn":"","ki-diff"],
    ["View / mode commands",t.commands||0,cmdModeSummary(t),"","ki-cmd"],
    ["Users",t.users||0,`On ${cmdPlural(t.devices||0,"device")}`,"","ki-users"]]);
}

const cmdChevron='<svg class="cmd-chevron" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg>';
const cmdMetric=(n,label,cls="")=>`<span class="cmd-metric ${n?cls:""}"><b>${fmtNum(n||0)}</b><small>${label}</small></span>`;
const cmdRisk=s=>(s.risky?`<span class="rep-badge fail">${fmtNum(s.risky)} risky</span>`:"")+
  (s.failures?`<span class="rep-badge fail">${fmtNum(s.failures)} failed</span>`:"");
const cmdAvatar=(kind,name)=>`<span aria-hidden="true" class="cmd-avatar ${kind}">${kind==="device"?CMD_IC.device:esc(Array.from(name.replace(/^[_-]+/,"")||name).slice(0,2).join("").toUpperCase())}</span>`;
function cmdGroupCard(g){
  const device=cmdTab==="device",peer=cmdPlural(g.peer_count,device?"user":"device");
  return `<details class="cmd-card cmd-group" data-kind="${cmdTab}" data-key="${esc(g.key)}">
    <summary>
      <span class="cmd-identity">${cmdAvatar(cmdTab,g.name)}
        <span><b>${esc(g.name)}</b><small>${device&&g.name!==g.key?esc(g.key)+" · ":""}${peer}</small></span></span>
      <span class="cmd-badges">${g.active?`<span class="pill UP">${fmtNum(g.active)} active</span>`:""}${cmdRisk(g)}</span>
      ${cmdMetric(g.sessions,"Sessions","cmd-v")}${cmdMetric(g.changes,"Config","cmd-c")}${cmdMetric(g.commands,cmdModeSummary(g))}
      <span class="cmd-stamp"><b>${cmdDate(g.last)}</b><small>Last activity · ${esc(bdClock(g.last))}</small></span>
      ${cmdChevron}
    </summary><div class="cmd-content"></div></details>`;
}
function cmdType(e){
  const [cls,tag]=cmdMark(e);
  const title=CMD_MODE_MARKS[e.mode_action]?.[2]||(e.config_mode?"Enter configuration mode":"");
  return `<span class="cmd-type ${cls}"${title?` title="${esc(title)}"`:""}>${esc(tag)}</span>`;
}
function cmdOutcome(e){
  const result=String(e.result||"").trim();
  // Omit display-only success and unavailable labels. A confirmed failed flag
  // is independent evidence; missing result text alone is never a failure.
  if(!result||/^(?:unknown|not reported|result not reported|not available|n\/a)$/i.test(result))
    return e.failed?'<span class="cmd-outcome failed">Failed</span>':"";
  if(!e.failed && /^(?:success|successful|succeeded|ok)$/i.test(result))return "";
  const tone=e.failed?"failed":/^(succ|ok$)/i.test(e.result||"")?"success":"";
  return `<span class="cmd-outcome ${tone}">${esc(e.result)}</span>`;
}
function cmdTerminal(e,preview=false){
  const label=e.result?"":"No outcome supplied for this command.";
  const copy=preview||!e.command?"":`<button type="button" class="cmd-copy" aria-label="Copy command" title="Copy command"><span class="cmd-copy-glyph" aria-hidden="true"></span></button>`;
  return `<span class="cmd-terminal"${label?` title="${label}"`:""}><code>${cmdHighlight(e.command||"",cmdSearch())}${e.shortened?"…":""}</code>${copy}</span>`;
}
async function cmdCopy(button){
  // Copy only the redacted command text. The prompt and sequence number are decorative.
  const code=button.parentElement.querySelector("code"),text=code.textContent;
  try{await navigator.clipboard.writeText(text)}
  catch{
    const range=document.createRange(),selection=window.getSelection();
    range.selectNodeContents(code);selection.removeAllRanges();selection.addRange(range);
    let copied=false;
    try{copied=document.execCommand("copy")}catch{}
    if(!copied)return toast("The command is selected. Copy it using your browser.",{type:"info"});
    selection.removeAllRanges();
  }
  button.innerHTML=COPY_DONE_IC;
  button.setAttribute("aria-label","Copied");
  setTimeout(()=>{button.innerHTML='<span class="cmd-copy-glyph" aria-hidden="true"></span>';button.setAttribute("aria-label","Copy command")},1500);
}
function cmdPreview(s){
  const e=s.latest;
  if(!e)return s.event_count?"":'<span class="cmd-preview is-empty">No commands recorded by this device</span>';
  return `<span class="cmd-preview"><span>Last command</span>${cmdType(e)}
    ${cmdTerminal(e,true)}
    ${cmdOutcome(e)}<time>${esc(bdClock(e.ts,true))}</time></span>`;
}
function cmdSessionCard(s){
  const device=s.device||s.device_ip,at=s.start||s.last;
  const source=s.status==="unmatched"?"Multiple possible sources":s.source_ip?"From "+s.source_ip:"";
  const end=s.status==="active"?"Active":s.end?bdClock(s.end):"No logout";
  const hasLogin=s.login_seen!==false&&s.start;
  const stamp=hasLogin?bdClock(s.start)+" → "+end:s.start?"First action · "+bdClock(s.start):s.end?"Logout · "+bdClock(s.end):"Last activity · "+bdClock(s.last);
  const origin=`<span class="cmd-identity">${cmdAvatar("user",s.username)}
      <span><b>${esc(s.username||"Unknown account")}</b>${source?`<small>${esc(source)}</small>`:""}</span></span>`;
  const target=`<span class="cmd-identity cmd-target">${CMD_IC.device}<span><b>${esc(device)}</b>
      ${s.device&&s.device!==s.device_ip?`<small>${esc(s.device_ip)}</small>`:""}</span></span>`;
  const overview=cmdTab==="session";
  const who=overview?`<span class="cmd-identity cmd-overview-id">${cmdAvatar("user",s.username||"Unknown")}<span><b>${esc(s.username||"Unknown account")}</b><small class="cmd-device-label">${esc(device)}</small>${s.device&&s.device!==s.device_ip?`<small class="cmd-ip">${esc(s.device_ip)}</small>`:""}</span></span><span class="cmd-origin-source">${esc(s.status==="unmatched"?"Multiple possible sources":s.source_ip||"Unavailable")}</span>`:cmdTab==="user"?target:origin;
  const config=Math.max(0,Number(s.changes)||0),mode=cmdModeCount(s),view=Math.max(0,(Number(s.commands)||0)-mode),total=config+view+mode;
  const bars=total?`<svg class="cmd-activity-bar" viewBox="0 0 100 4" preserveAspectRatio="none" aria-hidden="true"><rect class="ba-config" width="${config/total*100}" height="4"/><rect class="ba-view" x="${config/total*100}" width="${view/total*100}" height="4"/><rect class="ba-mode" x="${(config+view)/total*100}" width="${mode/total*100}" height="4"/></svg>`:"";
  return `<details class="cmd-card cmd-visit${cmdTab==="session"?" cmd-pair":""}" data-kind="session" data-key="${esc(s.key)}" data-row="${s.report_row_id}" data-status="${esc(s.status)}">
    <summary>
      ${who}
      <span class="cmd-badges">${cmdPill(s.status)}${cmdSaved(s)}${cmdRisk(s)}</span>
      <span class="cmd-work">${s.changes?`<b class="cmd-c">${cmdPlural(s.changes,"config command")}</b>`:""}
        ${s.commands?cmdModeSummary(s):!s.changes?cmdPlural(s.event_count||0,"event"):""}${overview?bars:""}</span>
      <span class="cmd-stamp"${hasLogin?"":' title="Login time is unavailable"'}><b>${esc(stamp)}</b>
        <small>${cmdDate(at)}${s.duration==null||!hasLogin?"":" · "+cmdDur(s.duration)}</small></span>
      ${cmdChevron}${cmdPreview(s)}
    </summary><div class="cmd-content"></div></details>`;
}
function cmdPageJump(page,pages){
  return `<form class="cmd-jump"><label>Page <input type="number" min="1" max="${pages}" value="${page}" required aria-label="Go to page"> of ${fmtNum(pages)}</label><button class="b" type="submit">Go</button></form>`;
}
function cmdPager(d,main=false){
  if(main&&d.pages<=1)return pagerBar("cmdSess",d);
  if(d.pages<=1)return "";
  const jump=cmdPageJump(d.page,d.pages);
  if(main)return pagerBar("cmdSess",d)+(d.pages>3?jump:"");
  return `<div class="cmd-subpager">
    <button type="button" class="b" data-subpage="${d.page-1}" ${d.page<=1?"disabled":""}>Previous</button>
    ${d.pages>3?jump:`<span>Page ${d.page} of ${d.pages}</span>`}
    <button type="button" class="b" data-subpage="${d.page+1}" ${d.page>=d.pages?"disabled":""}>Next</button></div>`;
}
function renderCmdSessions(jump){
  const d=cmdSess,list=$("#cmdSessList"),grouped=cmdTab!=="session";
  const rows=grouped?d.groups:d.sessions;
  $("#cmdSCount").textContent=(grouped?cmdPlural(d.total,CMD_VIEW[cmdTab].noun)+" · ":"")+cmdPlural(d.totals.sessions,"session")+(cmdHistory()?" · "+cmdPlural(d.totals.events,"matching command"):"");
  if(!rows.length){
    list.innerHTML='<div class="empty"><b>No sessions found</b>Try another search, filter or time period.</div>';return;
  }
  list.innerHTML=(grouped?"":'<div class="cmd-table-head" aria-hidden="true"><span>User / device</span><span>Source IP</span><span>Status</span><span>Activity</span><span>Session time · BDT</span><span></span></div>')+rows.map(grouped?cmdGroupCard:cmdSessionCard).join("")+cmdPager(d,true);
  if(jump){
    const key=cmdTab==="user"?jump.key.toLowerCase():jump.key;
    const el=[...list.querySelectorAll("details")].find(d=>d.dataset.key===key);
    if(el){el.open=true;cmdScrollTo(el)}
    else toast("This entry is outside the current search or time period.",{type:"info"});
  }
}
function cmdSaved(s){
  if(s.saved==null||s.failed)return "";
  return s.saved?`<span class="rep-badge saved" title="A save was logged or this device uses automatic saving. Check individual command results below.">Save / autosave</span>`:
    `<span class="rep-badge unsaved" title="No save was recorded after the last configuration command">No save logged</span>`;
}
/* one session's log: logged in -> every command in order -> logged out */
/* a configuration change that takes something away: undo (Huawei), no (Cisco), delete / deactivate (Juniper),
   unset (FortiGate), remove (MikroTik). */
const CMD_REMOVE=/^(undo|no|delete|deactivate|unset|purge)\b|(^\/|\s)remove\b/i;
/* commands that apply or store the configuration rather than add a line to it: commit (Huawei VRP 8, Juniper,
   XR), save (Huawei), write / copy running-config startup-config (Cisco), execute cfg save (FortiGate) */
const CMD_COMMIT=/^commit\b/i, CMD_SAVE=/^(?:save\b|wr(?:ite)?(?:\s+(?:mem(?:ory)?|startup-config))?$|copy\s+run\S*\s+start\S*|execute\s+cfg\s+save\b)/i;
const CMD_MODE_MARKS={
  "config-entry":["config-mode","Config mode","Enter or select configuration mode"],
  "mode-exit":["mode-exit","Mode exit","Leave a CLI context; this alone does not establish logout"],
  "navigate":["mode-nav","Navigation","Move within the CLI context"],
  "privilege":["mode-nav","Privilege","Change or select CLI privilege level"],
  "config-check":["mode-nav","Config check","Validate configuration without applying it"]
};
const cmdMark=e=>{
  if(Object.prototype.hasOwnProperty.call(CMD_MODE_MARKS,e.mode_action))return CMD_MODE_MARKS[e.mode_action];
  if(e.config_mode)return CMD_MODE_MARKS["config-entry"];
  if(e.kind!=="change")return ["cmd","view"];
  const c=(e.command||"").trim().replace(/^do\s+/i,"");
  if(e.save==="reply")return ["chg save","reply"];        // the answer to the save prompt (Huawei [Y/N])
  if(e.save==="echo")return ["chg save","echo"];        // a line the save or commit writes itself
  if(e.save==="save")return CMD_COMMIT.test(c)?["chg save","commit"]:["chg save","save"];
  if(/^configuration finished\b/i.test(c))return ["chg save","exit"];   // Cisco: left configuration mode
  return CMD_COMMIT.test(c)?["chg save","commit"]:CMD_SAVE.test(c)?["chg save","save"]:CMD_REMOVE.test(c)?["chg del","remove"]:["chg add","config"]};
function cmdHighlight(command,query){
  const index=query?command.toLowerCase().indexOf(query.toLowerCase()):-1;
  if(index<0)return esc(command);
  const end=index+query.length;
  return esc(command.slice(0,index))+"<mark>"+esc(command.slice(index,end))+"</mark>"+esc(command.slice(end));
}
function cmdLog(s,only){
  const offset=(s.event_page-1)*s.event_size||0;
  const lines=s.events.map((e,i)=>{
    const changedDay=(e.ts||"").slice(0,10)!==(s.start||"").slice(0,10);
    const [cls]=cmdMark(e);
    const source=e.ambiguous_source?"Multiple possible sources":e.source_ip&&e.source_ip!==s.source_ip?"From "+e.source_ip:"";
    return `<div class="l ${cls}${e.matched?" selected":""}${e.risky?" risk":""}" data-step="${offset+i}">
      <span class="cmd-step">${fmtNum(offset+i+1)}</span><time>${changedDay?cmdDate(e.ts)+"<br>":""}${esc(bdClock(e.ts,true))}</time>
      <span class="cmd-flags">${cmdType(e)}${e.risky?'<span class="cmd-type risk">Risky</span>':""}</span>
      ${cmdTerminal(e)}${cmdOutcome(e)}${source?`<span class="cmd-source">${esc(source)}</span>`:""}</div>`;
  }).join("");
  return lines||`<p class="cmd-quiet">${only?"No configuration commands on this session.":"No commands were recorded. The device may not be sending command logs."}</p>`;
}
function cmdDetails(d,only){
  const s=d.session,totals=s||d.totals;
  const button=only||totals.changes?`<button class="b cmd-only${only?" on":""}" type="button" data-only aria-pressed="${only}">Changes only</button>`:"";
  if(!s)return `<div class="cmd-detail-head"><b>${cmdPlural(d.total,"session")}</b><span>Active first · Newest login first</span>${button}</div>`+
    (d.sessions.map(cmdSessionCard).join("")||'<p class="d">No matching sessions.</p>')+cmdPager(d);
  const historyButton=s.username&&s.device_ip&&!(cmdHistory()&&cmdScopeFilters.user===s.username&&cmdScopeFilters.device===s.device_ip)?
    `<button type="button" class="b cmd-pair-history" title="Commands by this user on this device across sessions" data-account="${esc(s.username)}" data-router="${esc(s.device_ip)}">Command history</button>`:"";
  const label=s.status==="unmatched"?"Unmatched commands":s.of>1?`Session ${fmtNum(s.no)} of ${fmtNum(s.of)}`:"Session details";
  const hasLogin=s.login_seen!==false&&s.start;
  const start=hasLogin?`<small>Login · BDT</small><b>${cmdTimestamp(s.start)}</b>`:
    `<small>${s.start?"First action · BDT":"Login"}</small>${s.start?`<b>${cmdTimestamp(s.start)}</b>`:""}<span>No login event</span>`;
  const last=s.end||s.last;
  const coverage=cmdSess?.coverage;
  const historyStatus=coverage?.complete===true?"Complete":coverage?.complete===false?"Partial":"Not verified";
  const metric=(title,val,icon)=>`<div class="cmd-detail-metric ${icon}"><span>${title}</span><b>${fmtNum(val||0)}</b></div>`;
  return `<div class="cmd-detail-head"><span class="cmd-summary-count"><b>${label}</b> · <span class="cmd-range"></span></span>${historyButton}${button}</div>
    ${s.status==="unmatched"?'<div class="cmd-unsaved">Several source IPs were active for this account. The device sent no command IP, so these commands cannot be tied to a specific login.</div>':""}
    <div class="cmd-context">
      <div class="cmd-context-identity"><span class="cmd-context-person">${cmdAvatar("user",s.username||"Unknown")}<span><button class="cmd-user" type="button" data-go="user" data-key="${esc(s.username)}">${esc(s.username||"Unknown account")}&nbsp;↗</button><button class="cmd-user cmd-context-device" type="button" data-go="device" data-key="${esc(s.device_ip)}">${esc(s.device||s.device_ip)}&nbsp;↗</button></span></span><span class="cmd-context-address">Device ${esc(s.device_ip)} · ${s.source_ip?"Source "+esc(s.source_ip):"Source IP unavailable"}</span></div>
      <div>${start}</div>
      <div><small>${s.end?"Logout":"Last activity"} · BDT</small><b>${cmdTimestamp(last)}</b></div>
      <div><small>Duration</small><b>${hasLogin?cmdDur(s.duration):"Unavailable"}</b></div>
      <div title="Coverage of available report sources, not confirmation that every device emitted every event"><small>History status</small><b>${historyStatus}</b></div>
      <div class="cmd-context-state">${cmdPill(s.status)}${cmdRisk(s)}</div>
    </div>
    <div class="cmd-detail-metrics">${metric("Config commands",s.changes,"dm-config")}${metric("View commands",Math.max(0,Number(s.commands||0)-cmdModeCount(s)),"dm-view")}${metric("Mode commands",cmdModeCount(s),"dm-mode")}${metric("Failed commands",s.failures,"dm-failed")}</div>
    <div class="cmd-log-heading"><h4>Command history</h4><span>Times shown in BDT</span></div>
    ${s.saved===false?'<div class="cmd-unsaved">No save was recorded after the last configuration command.</div>':""}
    <div class="cmd-log" role="region" aria-label="Session command log" tabindex="0" data-size="${s.event_size}" data-first="${s.event_page}" data-last="${s.event_page}">${cmdLog(s,only)}</div>
    <div class="cmd-log-footer" aria-live="polite"></div>`;
}
function cmdLogFooter(body,s){
  const log=body.querySelector(".cmd-log"),first=+log.dataset.first,last=+log.dataset.last;
  const start=(first-1)*s.event_size+1,end=Math.min(last*s.event_size,s.event_total);
  const range=s.event_pages>1?`${fmtNum(start)}–${fmtNum(end)} of `:"";
  body.querySelector(".cmd-range").textContent=range+cmdPlural(s.event_total,"event");
  const missing=log.querySelector(".l:not(:has(.cmd-outcome))");
  const note=log.querySelector(".cmd-outcome")?"Only outcomes supplied by the device are shown.":"The logs contain no command outcomes for these lines.";
  const pages=first===last?`Page ${first}`:`Pages ${first}–${last}`;
  const controls=`<div class="cmd-subpager">
    ${first>1?`<button class="b" type="button" data-lines="${first-1}">Load earlier</button>`:""}
    <span>${pages} of ${fmtNum(s.event_pages)}</span>
    ${last<s.event_pages?`<button class="b" type="button" data-lines="${last+1}">Load more</button>`:""}
    ${s.event_pages>3?cmdPageJump(s.event_page,s.event_pages):""}</div>`;
  body.querySelector(".cmd-log-footer").innerHTML=(s.event_pages>1?controls:"")+(missing?`<p class="cmd-note">${note}</p>`:"");
}
// Adjacent database pages extend the same terminal. A direct jump can start a new range.
function cmdExtendLog(log,s,only){
  const earlier=s.event_page===+log.dataset.first-1;
  if(!earlier&&s.event_page!==+log.dataset.last+1)throw new Error("Unexpected command page. Refresh the report.");
  const edge=earlier?log.firstElementChild:log.lastElementChild;
  log.insertAdjacentHTML(earlier?"afterbegin":"beforeend",cmdLog(s,only));
  log.dataset[earlier?"first":"last"]=s.event_page;
  // Keep a couple of lines from the previous page in view at the join.
  const next=earlier?edge:edge.nextElementSibling;
  log.scrollTop=next.offsetTop-(earlier?log.clientHeight-54:54);
  log.focus({preventScroll:true});
}
async function cmdLoadCard(card,page=1,only=card.dataset.only==="1",extend=false){
  const {kind,key,row}=card.dataset,body=card.querySelector(".cmd-content"),seq=cmdSeq;
  const extra=row?{row,size:100}:{[kind]:key,size:10};
  const log=extend&&body.querySelector(".cmd-log");
  if(body.hasAttribute("aria-busy"))return;
  if(row&&cmdHistory())extra.group=cmdGroup();
  if(row&&!card.dataset.version&&(cmdSearch()||cmdHistory()))extra.locate=1;
  const version=card.dataset.version=String(Number(card.dataset.version||0)+1);
  card.dataset.only=only?"1":"0";
  body.setAttribute("aria-busy","true");
  if(!body.children.length)body.innerHTML=cmdLoading(row?"Loading commands…":"Loading sessions…");
  try{
    const data=await cmdReportApi({...cmdParams(),report:cmdReportId,...extra,page,changes_only:only?1:0});
    if(seq!==cmdSeq||!card.isConnected||version!==card.dataset.version)return;
    if(log)cmdExtendLog(log,data.session,only);
    else body.innerHTML=cmdDetails(data,only);
    if(data.session)cmdLogFooter(body,data.session);
    if(extra.locate&&card.open){
      const match=body.querySelector(cmdHistory()?".l.selected":"mark");
      match?.scrollIntoView({block:"center",behavior:"instant"});
    }
  }catch(e){
    if(seq!==cmdSeq||version!==card.dataset.version)return;
    const target=log?body.querySelector(".cmd-log-footer"):body;
    target.innerHTML=errorState("Could not load details",e)+(e.status===404?
      '<button class="b" type="button" data-refresh>Refresh report</button>':
      `<button class="b" type="button" ${log?"data-lines":"data-retry"}="${page}">Retry</button>`);
  }finally{
    if(version===card.dataset.version)body.removeAttribute("aria-busy");
  }
}
$o("#cmdSessList").addEventListener("toggle",e=>{
  const card=e.target;
  if(!card.matches("details.cmd-card")||!card.open)return;
  if(card.parentElement.id==="cmdSessList"&&card.dataset.kind==="session"&&!cmdHistory()){
    card.parentElement.querySelectorAll(":scope > .cmd-visit[open]").forEach(other=>{if(other!==card)other.open=false});
    if(document.activeElement===card.querySelector("summary"))$("#cmdReturnToSessions").focus({preventScroll:true});
    cmdScrollTo($("#radius-commands"));
  }
  if(card.dataset.version)return;
  const parent=card.parentElement.closest(".cmd-group");
  cmdLoadCard(card,1,parent?.dataset.only==="1");
},true);
$o("#cmdReturnToSessions").addEventListener("click",()=>{
  const card=$("#cmdSessList > .cmd-visit[open]");
  if(!card)return;
  card.open=false;
  requestAnimationFrame(()=>{card.querySelector("summary").focus({preventScroll:true});cmdScrollTo(card)});
});
$o("#cmdSessList").addEventListener("click",e=>{
  const b=e.target.closest("button");if(!b)return;
  const card=b.closest(".cmd-card");
  if(b.matches(".cmd-copy")){e.preventDefault();cmdCopy(b);return}
  if(b.dataset.account){
    cmdScopeFilters={user:b.dataset.account,device:b.dataset.router};
    $("#cmdHistoryFilter").value="";
    $("#cmdSQ").value="";
    cmdTab="session";cmdJumped="";PAGES.cmdSess=1;
    if(location.hash)history.pushState(null,"",location.pathname+location.search);
    loadCommands();cmdScrollTo($("#cmdSessCard"));
  }else if(b.dataset.go){
    if(cmdHistory()){cmdExitHistory();$("#cmdSQ").value=""}
    cmdJumped="";history.pushState(null,"",`#${b.dataset.go}=${encodeURIComponent(b.dataset.key)}`);
    PAGES.cmdSess=1;loadCommands();
  }else if(b.hasAttribute("data-only"))cmdLoadCard(card,1,card.dataset.only!=="1");
  else if(b.dataset.lines)cmdLoadCard(card,+b.dataset.lines,card.dataset.only==="1",true);
  else if(b.dataset.subpage){cmdScrollTo(card);cmdLoadCard(card,+b.dataset.subpage)}
  else if(b.hasAttribute("data-retry"))cmdLoadCard(card,+b.dataset.retry);
  else if(b.hasAttribute("data-refresh"))loadCommands({refresh:true});
});
$o("#cmdSessList").addEventListener("submit",e=>{
  if(!e.target.matches(".cmd-jump"))return;
  e.preventDefault();
  const card=e.target.closest(".cmd-card"),page=e.target.querySelector("input").valueAsNumber;
  if(card){
    const log=card.querySelector(":scope > .cmd-content > .cmd-log");
    if(log&&page>=+log.dataset.first&&page<=+log.dataset.last){
      log.querySelector(`[data-step="${(page-1)*Number(log.dataset.size)}"]`)?.scrollIntoView({block:"start"});
    }else if(log&&(page===+log.dataset.first-1||page===+log.dataset.last+1)){
      cmdLoadCard(card,page,card.dataset.only==="1",true);
    }else{cmdScrollTo(card);cmdLoadCard(card,page)}
  }
  else{PAGES.cmdSess=page;loadCommands();pagerTop("cmdSess")}
});
function cmdScrollTo(el){requestAnimationFrame(()=>el.scrollIntoView({block:"start",behavior:"instant"}))}
addEventListener("popstate",()=>{
  if(PAGE!=="radius-commands")return;
  cmdExitHistory();cmdJumped="";if(!location.hash)cmdTab="session";
  PAGES.cmdSess=1;loadCommands();
});
/* ---- devices that send logs ---- */
function renderCmdSources(){
  const list=cmdData.sources||[],box=$("#cmdSources");
  if(!list.length){box.innerHTML=`<div class="empty"><b>No device has sent logs yet</b>Devices appear here with their first message.</div>`;return}
  const rows=list,bar=cmdData.pagination?pagerBar("cmdSources",cmdData.pagination):"";
  box.innerHTML=`<div class="tbl"><table><thead><tr><th>Device</th><th class="ctr">Last message</th><th class="ctr">Messages</th><th class="ctr">User actions</th><th class="ctr">Status</th></tr></thead><tbody>`+
    rows.map(s=>`<tr><td>${cmdDevice(s.device,s.ip)}</td>
      <td class="when ctr">${fmtWhen(s.last_seen)}</td><td class="ctr">${fmtNum(s.received)}</td><td class="ctr">${fmtNum(s.recognized)}</td>
      <td class="ctr">${s.recognized?'<span class="pill UP">Running</span>':`<span class="pill k-change">No user actions yet</span>`}
        ${!s.recognized&&s.sample?`<details class="cmd-sample"><summary>Last message received</summary><code>${esc(s.sample)}</code></details>`:""}</td></tr>`).join("")+`</tbody></table></div>`+bar;
}

PAGES.cmdSources=PAGES.cmdSess=1;
for(const k of ["cmdSources","cmdSess"]){let v=0;try{v=+localStorage.getItem("dbms_page_size_"+k)}catch(e){}SIZES[k]=PAGE_SIZES.includes(v)?v:10}
REDRAW.cmdSources=loadCmdReceiver;REDRAW.cmdSess=()=>loadCommands();
$o("#cmdActionScope").addEventListener("click",e=>{
  const button=e.target.closest("[data-remove]");if(!button)return;
  delete cmdScopeFilters[button.dataset.remove];PAGES.cmdSess=1;loadCommands();
});
$o("#cmdSQ").addEventListener("input",()=>{clearTimeout(cmdT);cmdT=setTimeout(()=>{PAGES.cmdSess=1;loadCommands()},350)});
for(const selector of ["#cmdSFilter","#cmdHistoryFilter"])$o(selector).addEventListener("change",()=>{
  PAGES.cmdSess=1;loadCommands();
});
$o("#cmdBack").addEventListener("click",()=>{
  cmdExitHistory();$("#cmdSQ").value="";
  PAGES.cmdSess=1;loadCommands();
  $("#cmdSFilter input:checked").focus();
});
periodPicker("#cmdHours",()=>{PAGES.cmdSess=1;loadCommands()});
$o("#cmdRefresh").addEventListener("click",()=>loadCommands({refresh:true}));
$o("#cmdTabs").addEventListener("keydown",e=>{
  const tabs=[...e.currentTarget.querySelectorAll("[role=tab]")],i=tabs.indexOf(e.target);
  const next={ArrowLeft:(i+tabs.length-1)%tabs.length,ArrowRight:(i+1)%tabs.length,Home:0,End:tabs.length-1}[e.key];
  if(next==null)return;
  e.preventDefault();tabs[next].focus();tabs[next].click();
});
$o("#cmdTabs").addEventListener("click",e=>{
  const b=e.target.closest("[data-cmd-tab]");if(!b||(b.dataset.cmdTab===cmdTab&&!cmdHistory()))return;
  cmdExitHistory();
  cmdTab=b.dataset.cmdTab;cmdJumped="";PAGES.cmdSess=1;
  if(location.hash)history.pushState(null,"",location.pathname+location.search);
  loadCommands();
});
$o("#cmdCsv").addEventListener("click",()=>{
  if(!cmdReportId)return toast("Wait for the session report to finish preparing.",{type:"info"});
  location.href="/api/radius/commands/report/export?"+new URLSearchParams({...cmdParams(),group:cmdGroup(),report:cmdReportId});
});

/* ---- Export PDF: a clean, print-quality session report in a new window, saved with the browser's "Save
   as PDF" - the same no-library, no-server-change approach as Change Reports (pages/reports.js). Follows
   the current period, search and session filter: every matching session in one table,
   then the full login -> command -> logout log of every session that did something. ---- */
let cmdPdfHtml="";     /* the last generated PDF document (kept for checking the layout) */
$o("#cmdPdf").onclick=async()=>{
  const btn=$("#cmdPdf");if(btn.disabled)return;btn.disabled=true;
  try{
    if(!cmdReportId)throw new Error("Wait for the session report to finish preparing.");
    const report=cmdReportId,base=cmdParams(),q=base.q,list=[];
    if(cmdHistory()){
      const d=cmdSess,filter=[$("#cmdHistoryFilter").selectedOptions[0].textContent,base.user,base.device].filter(Boolean).join(" · ");
      if(d.totals.events>2000)throw new Error("For more than 2,000 commands, use Export CSV or choose a shorter period.");
      for(let page=1;page<=Math.ceil(d.totals.events/100);page++){
        const part=await cmdReportApi({...base,report,group:"action",page,size:100});
        list.push(...part.actions);
      }
      const rows=list.map(e=>`<tr><td>${esc(fmtBdDateTime(e.ts,true))}</td><td>${esc(e.username)}<br>${e.session_source?"Session IP ":""}${esc(e.ambiguous_source?"Multiple possible sources":e.source_ip||"IP not recorded")}</td>
        <td>${esc(e.device||e.device_ip)}<br>${esc(e.device_ip)}</td><td>${(e.mode_action||e.config_mode)?'<b class="config-mode">'+esc(cmdMark(e)[1])+'</b>':esc(e.save||e.kind)}${e.risky?" · Risky":""}<br><code>${esc(e.command)}</code></td><td>${esc(e.result||"Not reported")}</td></tr>`).join("");
      return cmdPrint(`<!doctype html><html lang="en"><meta charset="utf-8"><title>VAULT · Command history</title>
        <style>@page{size:A4 landscape;margin:14mm}body{font:12px/1.45 Arial;color:#0f1b33}table{width:100%;border-collapse:collapse;table-layout:fixed}th,td{text-align:left;padding:7px;border-bottom:1px solid #dce4f0;overflow-wrap:anywhere}th{background:#edf4ff}th:nth-child(4){width:35%}tr{break-inside:avoid}code{white-space:pre-wrap}.config-mode{color:#6234ac}</style>
        <h1>Command history</h1><p>VAULT · ${esc(cmdPer(d))} · Bangladesh time · ${cmdPlural(d.totals.events,"command")} · ${esc(filter)} ${q?" · "+esc(q):""}</p>
        ${d.coverage?.complete===false?"<b>Partial session history</b>":""}
        <table><thead><tr><th>Time</th><th>User / Source IP</th><th>Device / IP</th><th>Command</th><th>Result</th></tr></thead><tbody>${rows}</tbody></table></html>`);
    }
    let page=1,data;
    do{
      data=await cmdReportApi({...base,report,group:"session",page,size:50,print:1});
      if(data.totals.sessions>500||data.totals.events>20000)
        throw new Error("For more than 500 sessions or 20,000 events, use Export CSV or choose a shorter period.");
      list.push(...data.sessions);page++;
    }while(page<=data.pages);
    if(!list.length)return toast("No sessions match the current period, search or filter.",{type:"warning",title:"Nothing to export"});
    const t=data.totals||{},per=cmdPer(data);
    const who=(typeof ME!=="undefined"&&ME&&(ME.username||ME.name))||"";
    const now=new Date(),stamp=now.toLocaleString("en-GB",{timeZone:"Asia/Dhaka",day:"2-digit",month:"short",year:"numeric",hour:"2-digit",minute:"2-digit"});
    const n=v=>Number(v||0).toLocaleString("en-US");
    const day=v=>v?esc(fmtBdDateTime(v).split(", ")[0]):"";
    const rows=list.map((s,i)=>`<tr><td>${i+1}</td><td><b>${esc(s.username)}</b></td><td>${esc(s.device||s.device_ip)}<br><span class="m">${esc(s.device_ip)}</span></td>
      <td>${s.login_seen!==false&&s.start?`${day(s.start)}<br>${esc(bdClock(s.start,true))}`:"Not recorded"}</td>
      <td>${s.failed?"-":s.status==="active"?"Still logged in":s.end?`${day(s.end)}<br>${esc(bdClock(s.end))}`:"No logout"}</td>
      <td class="c">${s.failed?"-":esc(cmdDur(s.duration))}</td>
      <td class="c">${s.failed?'<span class="fail">Login refused</span>':`<span class="${s.status}">${esc((CMD_STATUS[s.status]||[s.status])[0])}</span>`}</td>
      <td class="c">${s.changes?`<span class="add">${s.changes}</span>`:'<span class="none">0</span>'}</td><td class="c">${fmtNum(s.commands)}</td></tr>`).join("");
    const mark=e=>{if(e.kind==="login")return ["in","▶ Logged in"+(e.source_ip?" from "+esc(e.source_ip):"")];
      if(e.kind==="logout")return ["out","◀ Logged out"];
      const [cls,tag]=cmdMark(e);
      const style=cls==="cmd"?"view":cls.replace("chg ","");
      return [style,`<span class="tag ${style}">${esc(tag)}</span>${esc(e.command)}`];
    };
    const details=list.map(s=>{
      const lines=s.failed?[['fail',`✕ Login refused${s.source_ip?" from "+esc(s.source_ip):""}`]]:
        [...(s.login_seen!==false&&s.start?[['in',`▶ Logged in${s.source_ip?" from "+esc(s.source_ip):""}`]]:[['in','Login not recorded']]),
         ...s.events.map(e=>{const [cls,html]=mark(e);return [cls,`${esc(fmtBdDateTime(e.ts,true))} · ${html} · ${esc(e.result||"Result not reported")}${e.risky?" · Risky":""}`]}),
         s.status==="closed"?['out',`◀ Logged out · ${esc(cmdDur(s.duration))} on the device`]:
         s.status==="unmatched"?['out','Multiple possible sources']:s.status==="active"?['now','● Still logged in']:['out','◀ No logout recorded (last activity)']];
      return `<section class="sess"><h3>${esc(s.username)} <small>on ${esc(s.device||s.device_ip)} (${esc(s.device_ip)})</small></h3>
        <p class="meta">${s.start?`${s.login_seen===false?"First action · ":""}${day(s.start)} ${esc(bdClock(s.start,true))}`:"Login not recorded"} → ${s.failed?"refused":s.status==="active"?"now":s.end?`${day(s.end)} ${esc(bdClock(s.end))}`:"no logout"}${!s.failed&&s.duration!=null?` · ${esc(cmdDur(s.duration))}`:""} · <span class="add">${s.changes} change${s.changes===1?"":"s"}</span> · ${cmdModeSummary(s)}</p>
        <div class="log">${lines.map(([cls,html])=>`<div class="ln ${cls}">${html}</div>`).join("")}</div></section>`;
    }).join("");
    const html=`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Session Log Report</title><style>
      @page{size:A4;margin:16mm 14mm 18mm}
      @page{@bottom-right{content:"Page " counter(page) " of " counter(pages);font:9px Arial,sans-serif;color:#64748b}@bottom-left{content:"VAULT - Session Log Report";font:9px Arial,sans-serif;color:#64748b}}
      *{box-sizing:border-box}body{margin:0;font:11px/1.45 "Segoe UI",Arial,sans-serif;color:#0f1b2d;-webkit-print-color-adjust:exact;print-color-adjust:exact}
      .bar{height:6px;background:linear-gradient(90deg,#2f5bea,#0ea5c6);border-radius:3px;margin-bottom:14px}
      header{display:flex;justify-content:space-between;align-items:flex-end;gap:20px;padding-bottom:10px;border-bottom:1px solid #d8e0ec;margin-bottom:14px}
      h1{margin:0;font-size:20px;letter-spacing:-.02em}header p{margin:3px 0 0;color:#5b6b82}
      .ids{text-align:right;color:#5b6b82;font-size:10px;line-height:1.6}.ids b{color:#0f1b2d}
      .kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-bottom:16px}
      .kpi{border:1px solid #d8e0ec;border-top:3px solid #2f5bea;border-radius:6px;padding:7px 9px}.kpi small{display:block;color:#5b6b82;font-size:9.5px}.kpi b{font-size:16px}
      .kpi:nth-child(2){border-top-color:#8a5600}.kpi:nth-child(3){border-top-color:#0ea5c6}.kpi:nth-child(4){border-top-color:#0e9566}
      h2{font-size:13px;margin:18px 0 8px;padding-bottom:4px;border-bottom:2px solid #2f5bea;color:#1e3a8a}
      table{width:100%;border-collapse:collapse;font-size:10px}th{background:#eef2f9;color:#334155;text-align:left;font-weight:700;padding:6px 7px;border-bottom:1px solid #cfd8e6}
      td{padding:5px 7px;border-bottom:1px solid #e6ebf3;vertical-align:top}tr{break-inside:avoid}tbody tr:nth-child(even) td{background:#f8fafc}
      .m{font-family:Consolas,monospace;color:#5b6b82;font-size:9px}.c{text-align:center}
      .add{color:#0e9566;font-weight:700}.del{color:#d63447;font-weight:700}.none{color:#94a3b8}.fail{color:#d63447;font-weight:700}
      .active{color:#0e9566;font-weight:700}.closed{color:#5b6b82}.no-logout{color:#8a5600;font-weight:700}
      .sess{break-inside:avoid-page;margin:0 0 12px;padding:9px 11px;border:1px solid #d8e0ec;border-left:4px solid #2f5bea;border-radius:6px}
      .sess h3{margin:0;font-size:12.5px}.sess h3 small{font-weight:400;color:#5b6b82}.meta{margin:2px 0 6px;color:#5b6b82;font-size:10px}
      .log{padding:6px 8px;background:#0b1222;border-radius:4px;font:9.5px/1.8 Consolas,monospace;color:#d4deec}
      .ln{overflow-wrap:anywhere;white-space:pre-wrap}.tag{display:inline-block;min-width:38px;text-align:center;border-radius:3px;padding:0 4px;margin-right:4px;font-size:8.5px;font-weight:700}
      .tag.view{background:#1e293b;color:#93a3bd}.tag.add{background:#0e3426;color:#7be0a8}.tag.del{background:#3b1820;color:#ff9aa2}.tag.save{background:#0e2a52;color:#9cc0ff}
      .ln.config-mode{color:#ede9fe;border-left:3px solid #c4b5fd;padding-left:5px;background:#30294e}
      .tag.config-mode{background:#ddd6fe;color:#391a68}
      .ln.in,.ln.now{color:#7be0a8}.ln.out{color:#93a3bd}.ln.fail{color:#ff9aa2}
      .note{margin-top:16px;padding:8px 10px;border-radius:6px;background:#f1f5fb;color:#475569;font-size:9.5px}
      @media screen{body{max-width:900px;margin:24px auto;padding:0 20px}.tip{position:sticky;top:0;margin:-24px -20px 16px;padding:10px 20px;background:#0f1a30;color:#e7eefc;font-size:12px}}
      @media print{.tip{display:none}}
    </style></head><body>
    <div class="tip">To save as PDF: in the print window choose <b>Destination: Save as PDF</b>, then Save.</div>
    <div class="bar"></div>
    <header><div><h1>Session Log Report</h1><p>VAULT · ${esc(per)}</p></div>
      <div class="ids">Generated <b>${esc(stamp)}</b> (Bangladesh time)${who?`<br>By <b>${esc(who)}</b>`:""}<br>Sessions in report <b>${n(list.length)}</b>${data.coverage?.complete?"":"<br>Partial source history"}${q?`<br>Search “${esc(q)}”`:""}</div></header>
    <div class="kpis"><div class="kpi"><small>Sessions</small><b>${n(t.sessions)}</b></div><div class="kpi"><small>Changes</small><b class="add">${n(t.changes)}</b></div>
      <div class="kpi"><small>Commands</small><b>${n(t.commands)}</b></div><div class="kpi"><small>Users</small><b>${n(t.users)}</b></div></div>
    <h2>Summary</h2>
    <table><thead><tr><th>#</th><th>User</th><th>Device</th><th>Login</th><th>Logout</th><th class="c">Duration</th><th class="c">Status</th><th class="c">Changes</th><th class="c">Commands</th></tr></thead><tbody>${rows}</tbody></table>
    ${details?`<h2>Session details</h2>${details}`:""}
    <p class="note">${data.coverage?.complete===false?"Partial session history. ":""}One card per login (a new login after a logout is a new session). Read from the devices' own syslog and RADIUS logins/accounting; a device without command logging turned on shows logins only. Period, search and filter follow what was chosen on the Session Log page.</p>
    </body></html>`;
    cmdPrint(html);
  }catch(e){toast(e.message,{type:"error",title:"Could not build the report"})}
  finally{btn.disabled=false}
};
function cmdPrint(html){
    cmdPdfHtml=html;
    document.getElementById("cmdPdfFrame")?.remove();
    const f=document.createElement("iframe");
    f.id="cmdPdfFrame";f.title="Session log report for printing";f.setAttribute("aria-hidden","true");
    f.style.cssText="position:fixed;right:0;bottom:0;width:0;height:0;border:0;visibility:hidden";
    document.body.append(f);
    const d=f.contentWindow.document;d.open();d.write(html);d.close();
    toast("Choose “Save as PDF” as the destination in the print window.",{type:"info",title:"Preparing the PDF"});
    setTimeout(()=>{try{f.contentWindow.focus();f.contentWindow.print()}catch(e){toast("The print window could not open. Use Ctrl+P on the report instead.",{type:"error",title:"PDF export failed"})}},350);
}
