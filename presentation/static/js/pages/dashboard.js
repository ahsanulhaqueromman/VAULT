/* VAULT - pages/dashboard.js
   Dashboard page: KPI cards, quick actions (server-rendered), alerts, recent activity, system events, portal
   access and the SVG charts. Everything shown comes from the app's own APIs; nothing is estimated.
   Loaded by presentation/templates/base.html on every screen; all scripts share one global scope (see core/helpers.js). */

/* ---- dashboard: graphs are plain SVG (no library), colours come from the CSS variables so dark mode works ---- */
/* the cards beside the main numbers, each from its own API. A card the template did not draw (an administrator's
   card for another role) is skipped, so its API is never called; one that fails shows its own error and a
   "Try again" button while the others still draw. */
const DASH_EXTRA=[
  ["#activity",()=>api("/api/logs?limit=30"),activityHTML,"Could not load recent activity"],
  ["#events",()=>api("/api/audit?limit=30"),eventsHTML,"Could not load system events"],
  ["#portal",()=>Promise.all([api("/api/users"),api("/api/users/signins?result=Failed&limit=3")]),portalHTML,"Could not load portal access"],
];
async function loadDashCard([sel,get,draw,what]){try{setHTML(sel,draw(await get()))}catch(e){setHTML(sel,errorState(what,e))}}
const dhakaClock=()=>new Intl.DateTimeFormat("en-US",{timeZone:"Asia/Dhaka",hour:"2-digit",minute:"2-digit"}).format(new Date());
async function loadDashboard(manual){
  clearTimeout(dashTimer);
  const btn=$o("#dashRefresh");if(manual===true)setBusy(btn,true);
  const extras=DASH_EXTRA.filter(([sel])=>$(sel)).map(loadDashCard);
  try{renderDashboard(await api("/api/dashboard"));$o("#dashUpd").textContent="Updated "+dhakaClock()}
  catch(e){toast(e.message,{type:"error",title:"Dashboard could not refresh"})}
  await Promise.allSettled(extras);
  setBusy(btn,false);
  clearTimeout(dashTimer);     /* two loads can overlap (tab shown again, Refresh): keep one timer, not two chains */
  dashTimer=setTimeout(()=>{if(!document.hidden)loadDashboard()},30000);
}
if(PAGE==="dashboard")document.addEventListener("visibilitychange",()=>{if(!document.hidden)loadDashboard()});
$o("#dashRefresh").onclick=()=>loadDashboard(true);
// Dashboard KPI shortcuts: make key totals useful navigation targets.
$o("#kpis").addEventListener("click",e=>{const card=e.target.closest("[data-go]");if(card)showTab(card.dataset.go)});
const noData=t=>`<div class="nodata">${t}</div>`;
function barChart(days){
  const W=640,H=210,L=30,B=26,T=10,n=days.length,max=Math.max(4,...days.map(d=>d.ok+d.same+d.bad)),bw=(W-L)/n;
  if(!days.some(d=>d.ok+d.same+d.bad))return noData("No backups in the last 14 days");
  let g="",totOk=0,totSame=0,totBad=0;
  for(let i=0;i<=4;i++){const y=T+(H-T-B)*(1-i/4);g+=`<line x1="${L}" x2="${W}" y1="${y}" y2="${y}" class="gl"/><text x="${L-6}" y="${y+4}" class="ax" text-anchor="end">${Math.round(max*i/4)}</text>`}
  days.forEach((d,i)=>{
    const x=L+i*bw+bw*.18,w=bw*.64;let y=H-B;
    totOk+=d.ok||0;totSame+=d.same||0;totBad+=d.bad||0;
    [["ok",d.ok],["same",d.same],["bad",d.bad]].forEach(([k,v])=>{if(!v)return;const h=v/max*(H-T-B);y-=h;const lbl=k==="ok"?"saved":k==="same"?"unchanged":"failed";g+=`<rect x="${x}" y="${y}" width="${w}" height="${h}" class="s-${k} ch-pt" rx="2" tabindex="0" aria-label="${esc(d.d)}: ${v} ${lbl}"><title>${d.d}: ${v} ${lbl}</title></rect>`});
    if(i%2===0||n<8)g+=`<text x="${x+w/2}" y="${H-8}" class="ax" text-anchor="middle">${d.d.slice(5)}</text>`;
  });
  return `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Backups per day: ${totOk} saved, ${totSame} unchanged, ${totBad} failed" style="width:100%;height:auto">${g}</svg>`;
}
function donut(st,total){
  if(!total)return noData("No devices yet");
  const parts=[["SUCCESS","Saved","var(--ok)"],["UNCHANGED","Unchanged","var(--info)"],["FAILED","Failed","var(--bad)"],["NONE","Not run","var(--idle)"]];
  const r=52,C=2*Math.PI*r;let off=0,arcs="";
  parts.forEach(([k,,c])=>{const v=st[k];if(!v)return;const len=v/total*C;arcs+=`<circle cx="70" cy="70" r="${r}" fill="none" stroke="${c}" stroke-width="18" stroke-dasharray="${len} ${C-len}" stroke-dashoffset="${-off}" transform="rotate(-90 70 70)"/>`;off+=len});
  const done=st.SUCCESS+st.UNCHANGED,pct=Math.round(done/total*100);
  return `<div class="donut"><svg viewBox="0 0 140 140" width="150" height="150" role="img" aria-label="Backup result per device: ${pct}% healthy (${done} of ${total})"><circle cx="70" cy="70" r="${r}" fill="none" stroke="var(--line)" stroke-width="18"/>${arcs}
    <text x="70" y="68" text-anchor="middle" class="dn1">${pct}%</text><text x="70" y="86" text-anchor="middle" class="ax">healthy</text></svg>
    <ul>${parts.map(([k,l,c])=>`<li><i style="background:${c}"></i>${l}<b>${st[k]}</b></li>`).join("")}</ul></div>`;
}
function lineChart(ping,monitorOn){
  if(!monitorOn&&ping.length<2)return noData("The ping monitor is off: set DBMS_PING_SECONDS in .env to turn it on.");
  if(ping.length<2)return noData("Collecting data. The first points appear after a couple of minutes.");
  const W=640,H=210,L=40,B=26,T=10,n=ping.length,pts=ping.map((p,i)=>[L+i/(n-1)*(W-L-6),T+(H-T-B)*(1-(p.total?p.up/p.total:0))]);
  let g="";
  [0,25,50,75,100].forEach(v=>{const y=T+(H-T-B)*(1-v/100);g+=`<line x1="${L}" x2="${W}" y1="${y}" y2="${y}" class="gl"/><text x="${L-6}" y="${y+4}" class="ax" text-anchor="end">${v}%</text>`});
  const line=pts.map((p,i)=>(i?"L":"M")+p[0].toFixed(1)+" "+p[1].toFixed(1)).join(" ");
  g+=`<path d="${line} L${pts[n-1][0]} ${H-B} L${pts[0][0]} ${H-B}Z" class="area"/><path d="${line}" class="ln" pathLength="1"/>`;
  [0,Math.floor(n/2),n-1].forEach(i=>g+=`<text x="${pts[i][0]}" y="${H-8}" class="ax" text-anchor="${i===0?"start":i===n-1?"end":"middle"}">${bdClock(ping[i].ts)}</text>`);
  pts.forEach((p,i)=>{const lbl=`${bdClock(ping[i].ts)}: ${ping[i].up}/${ping[i].total} online${ping[i].avg_ms!=null?", avg "+ping[i].avg_ms+" ms":""}`;g+=`<circle cx="${p[0]}" cy="${p[1]}" r="6" fill="transparent" class="ch-pt" tabindex="0" aria-label="${esc(lbl)}"><title>${lbl}</title></circle>`});
  const latest=ping[n-1];
  return `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Devices online over 24 hours: latest ${latest.up} of ${latest.total} online" style="width:100%;height:auto">${g}</svg>`;
}
/* one device row: coloured dot, name + IP (and the reason), time on the right; opens the device page */
const devRow=(d,kind,right,why)=>{const label=esc(d.name||d.ip),href=d.id?`/devices/${d.id}`:"/devices";
  return `<li><a href="${href}"><i class="dot ${kind}" aria-hidden="true"></i><span class="nm"><b>${label}</b><span>${d.name?esc(d.ip):""}${why?`${d.name?" · ":""}<em title="${esc(why)}">${esc(why)}</em>`:""}</span></span><span class="when">${right}</span></a></li>`};
const more=(n,shown,href,what)=>n>shown?`<a class="dl-more" href="${href}">+ ${fmtNum(n-shown)} more ${what}</a>`:"";
/* 3700 -> "1 h 1 m"; seconds as a short duration */
const ago=s=>s<90?"1 min":s<3600?Math.round(s/60)+" min":s<86400?Math.floor(s/3600)+" h "+Math.floor(s%3600/60)+" m":Math.floor(s/86400)+" d "+Math.floor(s%86400/3600)+" h";
/* Backup age: one stacked bar (24 h / 7 d / 30 d / older / never) and the devices with the oldest backup */
function ageHTML(x,total){
  if(!total)return noData("No devices yet");
  const parts=[["day","Last 24 h","ok"],["week","1 to 7 days","info"],["month","8 to 30 days","warn"],["older","Over 30 days","bad"],["never","Never","idle"]];
  const b=x.buckets,fresh=b.day+b.week;
  const bar=parts.map(([k,l,c])=>b[k]?`<i class="ag-${c}" style="width:${b[k]/total*100}%" title="${l}: ${fmtNum(b[k])}"></i>`:"").join("");
  const lg=parts.map(([k,l,c])=>`<li><i class="ag-${c}"></i><span>${l}</span><b>${fmtNum(b[k])}</b></li>`).join("");
  const rows=x.oldest.length?`<h4><span>Oldest backups</span></h4><ul class="dl">${x.oldest.map(r=>devRow(r,r.days==null||r.days>30?"bad":"warn",
    r.days==null?`<span class="tagx bad">Never</span>`:`${fmtNum(r.days)} day${r.days===1?"":"s"}`)).join("")}</ul>`:"";
  return `<div class="age"><div class="age-top"><strong>${Math.round(fresh/total*100)}%</strong><span>backed up in the last 7 days</span></div>
    <div class="age-bar" role="img" aria-label="Backup age of ${fmtNum(total)} devices">${bar}</div><ul class="age-lg">${lg}</ul></div>${rows}`;
}
/* Response time: median, 95th percentile, how many are slow, and the slowest devices */
function rttHTML(r,monitorOn){
  if(!r)return noData(monitorOn?"Waiting for the first ping check.":"The ping monitor is off: set DBMS_PING_SECONDS in .env to turn it on.");
  if(!r.answered)return noData("No device answered the last ping check.");
  const st=(l,v,c,s)=>`<div><small>${l}</small><strong class="${c}">${v}</strong><span>${s}</span></div>`;
  const mx=Math.max(1,...r.slowest.map(d=>d.ms));
  const tone=ms=>ms>=r.slow_ms?"bad":ms>=r.slow_ms/2?"warn":"ok";
  return `<div class="rtt-st">${st("Median",r.median_ms+" ms","","half answer faster")}${st("95th percentile",r.p95_ms+" ms",r.p95_ms>=r.slow_ms?"r":"","19 in 20 answer faster")}
    ${st(`${r.slow_ms} ms or more`,fmtNum(r.slow),r.slow?"r":"g",`of ${fmtNum(r.answered)} answering`)}</div>
    ${r.slowest.length?`<h4><span>Slowest devices</span></h4><ul class="dl rtt-l">${r.slowest.map(d=>`<li><a href="/devices/${d.id}"><i class="dot ${tone(d.ms)}" aria-hidden="true"></i><span class="nm"><b>${esc(d.name||d.ip)}</b><span>${d.name?esc(d.ip):""}</span></span><span class="when"><span class="rtt-bar"><i class="ag-${tone(d.ms)==="ok"?"ok":tone(d.ms)}" style="width:${d.ms/mx*100}%"></i></span>${d.ms} ms</span></a></li>`).join("")}</ul>`:""}`;
}
/* one hardware alarm (power supply, fan, temperature, CPU from the device's syslog): since when, what, the
   device's own message; administrators can close one the device will not clear itself */
function hwRow(r,canDismiss){
  const why=r.label+(r.count>1?` · ${fmtNum(r.count)} times`:"")+(r.silenced?` · silenced${r.silenced_by?` by ${r.silenced_by}`:""}`:"")+(r.text?` · ${r.text}`:"");
  const row=devRow({id:r.device_id,name:r.name,ip:r.device_ip},r.severity==="critical"?"bad":"warn",
    `<span title="Since ${esc(fmtBdDateTime(r.first_at))}, last ${esc(fmtBdDateTime(r.last_at))}">${esc(fmtBdDateTime(r.first_at))}</span>`,why);
  return canDismiss?row.replace(/<\/li>$/,`<button class="hw-x" type="button" data-hw-dismiss="${r.id}" data-hw-what="${esc(r.label)} on ${esc(r.name||r.device_ip)}" title="Dismiss: use when the device will not say it is fine again" aria-label="Dismiss the ${esc(r.label)} alarm on ${esc(r.name||r.device_ip)}">×</button></li>`):row;
}
/* one login that did not go through RADIUS (a local account on the device): who, from where, when;
   administrators acknowledge it once they know why */
function bgRow(r){
  const row=devRow({id:r.device_id,name:r.name,ip:r.device_ip},"bad",esc(fmtBdDateTime(r.at)),
    `Local account ${r.username}`+(r.source_ip?` from ${r.source_ip}`:""));
  return row.replace(/<\/li>$/,`<button class="hw-x" type="button" data-bg-ack="${r.id}" data-bg-what="${esc(r.username)} on ${esc(r.name||r.device_ip)}" title="Acknowledge: you know why this login happened" aria-label="Acknowledge the login of ${esc(r.username)} on ${esc(r.name||r.device_ip)}">×</button></li>`);
}
/* one saved configuration change nobody has reviewed: when, what changed and who (Session Log);
   operators open the diff and mark it reviewed */
function rvRow(r,can){
  const row=devRow({id:r.device_id,name:r.name,ip:r.ip},"warn",esc(fmtBdDateTime(r.at)),
    r.what+(r.changed_by?` · by ${r.changed_by}`:""));
  if(!can)return row;
  return row.replace(/<\/li>$/,`<span class="rv-acts"><button class="link" type="button" data-rv-diff data-d="${esc(r.name)}" data-a="${esc(r.previous)}" data-b="${esc(r.file)}">Diff</button><button class="hw-x rv-ok" type="button" data-rv-ok="${r.id}" title="Mark reviewed" aria-label="Mark the change on ${esc(r.name||r.ip)} reviewed">✓</button></span></li>`);
}
/* backup on configuration change: when this changed device is backed up, and why then (domain/scheduling/rules.py) */
const CHANGE_WHY={saved:"2 minutes after the save",quiet:"10 minutes after the last change",
  deadline:"20 minutes after the first change",retry:"the last try failed; tried again 30 minutes later",running:"being backed up now"};
function changeBackupTag(b){
  if(!b)return "";
  const when=b.in_s>0?`Backup in ${ago(b.in_s)}`:"Backing up now";
  const tip=b.why==="running"?"Being backed up now by backup on configuration change":b.in_s>0?`Automatic backup at ${fmtBdDateTime(b.at)}: ${CHANGE_WHY[b.why]||""}`:"Due now: starts within a minute, or after the backup job that is running";
  return `<span class="tagx warn chg-bk" title="${esc(tip)}">${when}</span>`;
}
/* one unexpected SNMP reboot (sysUpTime dropped since the previous poll): operators acknowledge it */
function rbRow(r,canAck){
  const detail=(r.prev_uptime_text?`Prev uptime ${r.prev_uptime_text}`:"Uptime reset")+(r.uptime_text?` → now ${r.uptime_text}`:"");
  const row=devRow({id:r.device_id,name:r.name,ip:r.ip},"warn",esc(fmtBdDateTime(r.reboot_detected_at)),detail)
    .replace(`/devices/${r.device_id}`,`/devices/${r.device_id}#snmp`);
  return canAck?row.replace(/<\/li>$/,`<button class="hw-x rv-ok" type="button" data-rb-ack="${r.device_id}" title="Acknowledge reboot" aria-label="Acknowledge reboot on ${esc(r.name||r.ip)}">✓</button></li>`):row;
}
/* one SNMP Power Supply, CPU, or High Temperature alert */
function snmpHealthRow(r){
  const tags=[];
  if(r.psu_alert_open)tags.push(`PSU ${r.psu_on}/${r.psu_total} ON (${r.psu_down} down)`);
  if(r.cpu_alert_open&&r.cpu_percent!=null)tags.push(`CPU ${r.cpu_percent}%`);
  if(r.temp_alert_open&&r.temperature_c!=null)tags.push(`Temp ${r.temperature_c}°C`);
  const detail=tags.join(" · ")+(r.psu_detail&&r.psu_alert_open?` · ${r.psu_detail}`:(r.temperature_detail&&r.temp_alert_open?` · ${r.temperature_detail}`:""));
  return devRow({id:r.device_id,name:r.name,ip:r.ip},(r.psu_alert_open||r.temp_alert_open)?"bad":"warn",r.last_poll_at?esc(fmtBdDateTime(r.last_poll_at)):"",detail)
    .replace(`/devices/${r.device_id}`,`/devices/${r.device_id}#snmp`);
}
function snmpOverviewHTML(s,totalDevices){
  if(!s||!s.polled)return "";
  const kpi=(label,val,cls,sub)=>`<div class="kpi"><small>${label}</small><strong class="${cls}">${val}</strong><span class="d">${sub}</span></div>`;
  const monSub=s.failed?`${fmtNum(s.failed)} poll failed`:`${fmtNum(s.polled)} polled · responding OK`;
  const psuVal=s.psu_total?`${ofTotal(s.psu_on,s.psu_total)} ON`:"-";
  const psuCls=s.psu_total?(s.psu_down?"r":"g"):"";
  const psuSub=s.psu_total?(s.psu_down?`${fmtNum(s.psu_down)} PSU down`:"All PSUs normal"):"No PSU sensors reported";
  const peakVal=`${s.max_temp_c!=null?s.max_temp_c+"°C":"-"} · ${s.max_cpu_percent!=null?s.max_cpu_percent+"%":"-"}`;
  const alertDevs=(s.temp_alert_devices||0)+(s.cpu_alert_devices||0);
  const peakCls=alertDevs?"r":(s.max_temp_c!=null||s.max_cpu_percent!=null?"":"");
  const peakSub=alertDevs?`${s.temp_alert_devices?fmtNum(s.temp_alert_devices)+" high temp":""}${s.temp_alert_devices&&s.cpu_alert_devices?" · ":""}${s.cpu_alert_devices?fmtNum(s.cpu_alert_devices)+" high CPU":""}`:"Within normal range";
  const portPct=s.ports_total?Math.round(s.ports_up/s.ports_total*100):0;
  const portSub=s.ports_total?`${fmtNum(s.ports_down)} Down · ${portPct}% active links`:"No interface counts yet";

  const hotRows=(s.hottest||[]).map(r=>{
    const cls=r.temp_alert_open?"bad":(r.temperature_c>=55?"warn":"ok");
    const row=devRow({id:r.device_id,name:r.name,ip:r.ip},cls,`<span class="snmp-pill ${cls}"><i></i>${r.temperature_c}&deg;C</span>`,r.model_name||"");
    return row.replace(`/devices/${r.device_id}`,`/devices/${r.device_id}#snmp`);
  }).join("");
  const busyRows=(s.busiest||[]).map(r=>{
    const cls=r.psu_alert_open?"bad":(r.cpu_alert_open?"warn":"ok");
    const bits=[];
    if(r.psu_total>0)bits.push(`PSU ${fmtNum(r.psu_on)}/${fmtNum(r.psu_total)}`);
    if(r.cpu_percent!=null)bits.push(`CPU ${r.cpu_percent}%`);
    const right=`<span class="snmp-pill ${cls}"><i></i>${esc(bits.join(" · ")||"OK")}</span>`;
    const row=devRow({id:r.device_id,name:r.name,ip:r.ip},cls,right,r.model_name||"");
    return row.replace(`/devices/${r.device_id}`,`/devices/${r.device_id}#snmp`);
  }).join("");

  return `<div class="kpis dash-snmp-kpis">
    ${kpi("SNMP monitored",ofTotal(s.ok,totalDevices||s.polled),s.failed?"":"g",monSub)}
    ${kpi("Power supplies",psuVal,psuCls,psuSub)}
    ${kpi("Peak Temp &amp; CPU",peakVal,peakCls,peakSub)}
    ${kpi("Physical ports",s.ports_total?`${fmtNum(s.ports_up)} Up`:"-",s.ports_total?(s.ports_up?"g":""):"",portSub)}
  </div>
  ${(hotRows||busyRows)?`<div class="dash-snmp-lists">
    <div class="dash-snmp-col"><h4><span>Hottest devices</span></h4>${hotRows?`<ul class="dl">${hotRows}</ul>`:noData("No temperature sensors reported")}</div>
    <div class="dash-snmp-col"><h4><span>CPU &amp; PSU watch</span></h4>${busyRows?`<ul class="dl">${busyRows}</ul>`:noData("No CPU or PSU telemetry yet")}</div>
  </div>`:""}`;
}
function attentionHTML(a,bg){
  if(!a)return noData("No data");
  const parts=[],hw=a.hardware,rv=a.review,rb=a.reboots,sh=a.snmp_health;
  if(bg&&bg.count)parts.push(`<h4><span>Logins without RADIUS</span><b class="r">${fmtNum(bg.count)}</b></h4><ul class="dl hw-l">${bg.rows.map(bgRow).join("")}</ul>${bg.count>bg.rows.length?`<p class="dl-note">+ ${fmtNum(bg.count-bg.rows.length)} more logins without RADIUS.</p>`:""}`);
  if(hw&&hw.count)parts.push(`<h4><span>Hardware alarms</span><b class="r">${fmtNum(hw.count)}</b></h4><ul class="dl hw-l">${hw.rows.map(r=>hwRow(r,hw.can_dismiss)).join("")}</ul>${hw.count>hw.rows.length?`<p class="dl-note">+ ${fmtNum(hw.count-hw.rows.length)} more hardware alarms.</p>`:""}`);
  if(sh&&sh.count)parts.push(`<h4><span>PSU, CPU &amp; Temperature alerts (SNMP)</span><b class="r">${fmtNum(sh.count)}</b></h4><ul class="dl">${sh.rows.map(snmpHealthRow).join("")}</ul>${sh.count>sh.rows.length?`<p class="dl-note">+ ${fmtNum(sh.count-sh.rows.length)} more hardware health alerts.</p>`:""}`);
  if(rb&&rb.count)parts.push(`<h4><span>Unexpected reboots (SNMP)</span>${rb.can_ack&&rb.count>1?`<button class="link rv-all" type="button" data-rb-all="${rb.count}">Acknowledge all</button>`:""}<b class="r w">${fmtNum(rb.count)}</b></h4><ul class="dl hw-l">${rb.rows.map(r=>rbRow(r,rb.can_ack)).join("")}</ul>${rb.count>rb.rows.length?`<p class="dl-note">+ ${fmtNum(rb.count-rb.rows.length)} more unexpected reboots.</p>`:""}`);
  if(rv&&rv.count)parts.push(`<h4><span>Changes to review</span>${rv.can_review&&rv.count>1?`<button class="link rv-all" type="button" data-rv-all="${rv.count}">Mark all reviewed</button>`:""}<b class="r w">${fmtNum(rv.count)}</b></h4><ul class="dl hw-l">${rv.rows.map(r=>rvRow(r,rv.can_review)).join("")}</ul>${rv.count>rv.rows.length?`<p class="dl-note">+ ${fmtNum(rv.count-rv.rows.length)} more changes to review.</p>`:""}`);
  if(a.offline.length)parts.push(`<h4><span>Offline now</span><b class="r">${fmtNum(a.offline_count)}</b></h4><ul class="dl">${a.offline.map(d=>devRow(d,"bad",`<span class="tagx bad">${d.down_s?"Down "+ago(d.down_s):"Offline"}</span>`)).join("")}</ul>${more(a.offline_count,a.offline.length,"/devices","offline")}`);
  if(a.failed.length)parts.push(`<h4><span>Last backup failed</span><b class="r">${fmtNum(a.failed_count)}</b></h4><ul class="dl">${a.failed.map(d=>devRow(d,"bad",d.ts?esc(fmtBdDateTime(d.ts)):"",d.message)).join("")}</ul>${more(a.failed_count,a.failed.length,"/devices","failed")}`);
  const u=a.unsaved;
  if(u&&u.count)parts.push(`<h4><span>Changed since the last backup</span><b class="r w">${fmtNum(u.count)}</b></h4><ul class="dl">${u.rows.map(r=>devRow({id:r.id,name:r.name,ip:r.ip},"warn",esc(fmtBdDateTime(r.ts))+changeBackupTag(r.backup),"by "+r.user)).join("")}</ul><p class="dl-note">${u.rows.some(r=>r.backup)?"Changed since the last good backup. Backup on configuration change takes a new one at the time shown.":"Changed since the last good backup."}</p>`);
  if(a.retry_count)parts.push(`<p class="dl-note">${fmtNum(a.retry_count)} device${a.retry_count===1?"":"s"} will be retried automatically. <a class="link" href="/jobs">Backup Jobs</a></p>`);
  if(!parts.length)return `<div class="allgood"><i aria-hidden="true"></i><b>All clear</b><span>${a.offline_count==null?"Every last backup succeeded. Online status appears once the ping monitor has run.":"Every device answers ping and every last backup succeeded."}</span></div>`;
  return parts.join("");
}
/* Changes to review: open the diff, mark one or all reviewed (operators) */
document.addEventListener("click",async e=>{
  const d=e.target.closest("[data-rv-diff]");
  if(d){e.preventDefault();diffFile(d.dataset.d,d.dataset.a,d.dataset.b);return}
  const one=e.target.closest("[data-rv-ok]"),all=e.target.closest("[data-rv-all]");
  if(!one&&!all)return;
  e.preventDefault();
  try{
    if(all){
      const ok=await confirmAction({title:`Mark all ${all.dataset.rvAll} changes reviewed?`,message:"Use this after a planned change window, once you know what changed. Each change stays in the backups and the audit trail.",
        confirm:"Mark all reviewed",danger:false,run:()=>api("/api/changes/reviewed",J("POST",{}))});
      if(!ok)return;
      toast("All changes are marked as reviewed.",{title:"Reviewed"});
    }else{
      await api(`/api/changes/${encodeURIComponent(one.dataset.rvOk)}/reviewed`,J("POST",{}));
      toast("The change is marked as reviewed.",{title:"Reviewed"});
    }
  }catch(err){toast(err.message,{type:"error"});return}
  loadNotifications();
  if(PAGE==="dashboard")loadDashboard();
});
/* Acknowledge a login without RADIUS (administrators) */
document.addEventListener("click",async e=>{
  const b=e.target.closest("[data-bg-ack]");if(!b)return;
  e.preventDefault();
  const ok=await confirmAction({title:"Acknowledge this login?",
    message:`${b.dataset.bgWhat} logged in with a local account, not through RADIUS. Acknowledge it once you know why (RADIUS was down, planned emergency access). It stays in the audit trail.`,
    confirm:"Acknowledge",danger:false,run:()=>api(`/api/break-glass/${encodeURIComponent(b.dataset.bgAck)}/acknowledge`,J("POST",{}))});
  if(!ok)return;
  toast("The login was acknowledged.",{title:"Acknowledged"});
  loadNotifications();
  if(PAGE==="dashboard")loadDashboard();
});
/* Dismiss a hardware alarm (administrators) */
document.addEventListener("click",async e=>{
  const b=e.target.closest("[data-hw-dismiss]");if(!b)return;
  e.preventDefault();
  const ok=await confirmAction({title:"Dismiss this hardware alarm?",
    message:`${b.dataset.hwWhat}. Use this when the device will not report that it is fine again, for example a power supply removed for good. If the device reports the fault again, a new alarm opens.`,
    confirm:"Dismiss",danger:false,run:()=>api(`/api/hardware-alarms/${encodeURIComponent(b.dataset.hwDismiss)}/dismiss`,J("POST",{}))});
  if(!ok)return;
  toast("The alarm was dismissed.",{title:"Alarm dismissed"});
  loadNotifications();
  if(PAGE==="dashboard")loadDashboard();
});
/* Acknowledge unexpected SNMP reboot alerts (operators) */
document.addEventListener("click",async e=>{
  const one=e.target.closest("[data-rb-ack]"),all=e.target.closest("[data-rb-all]");
  if(!one&&!all)return;
  e.preventDefault();
  try{
    if(all){
      const ok=await confirmAction({title:`Acknowledge all ${all.dataset.rbAll} SNMP reboots?`,message:"Clears the unexpected reboot alerts from Needs attention.",confirm:"Acknowledge all",danger:false,run:()=>api("/api/snmp/reboots/acknowledge-all",J("POST",{}))});
      if(!ok)return;
      toast("All SNMP reboot alerts acknowledged.",{title:"Acknowledged"});
    }else{
      await api(`/api/snmp/reboots/${encodeURIComponent(one.dataset.rbAck)}/acknowledge`,J("POST",{}));
      toast("Unexpected reboot alert acknowledged.",{title:"Acknowledged"});
    }
  }catch(err){toast(err.message,{type:"error"});return}
  loadNotifications(true);
  if(PAGE==="dashboard")loadDashboard();
});
function changesHTML(rows){
  if(!rows||!rows.length)return noData("No configuration changes saved yet");
  /* name, then IP, then the date on its own line (the card can be narrow) */
  return `<ul class="dl">${rows.map(r=>`<li><a href="${r.id?`/devices/${r.id}`:"/backups"}"><i class="dot ok" aria-hidden="true"></i><span class="nm"><b>${esc(r.name||r.ip)}</b>${r.name?`<span>${esc(r.ip)}</span>`:""}<small>${esc(fmtBdDateTime(r.ts))}</small></span><span></span></a></li>`).join("")}</ul>`;
}
/* Remove from the Dashboard: the x on a Recent activity or System events row hides it on this Dashboard only,
   in this browser (localStorage). The Activity Logs and the audit trail keep every entry; nothing is deleted.
   The card then shows the next newest row; a removed row does not come back to the card. */
const DASH_SHOW=4,DASH_HIDE_KEY="vault_dash_hidden";
function dashHidden(card){try{return (JSON.parse(localStorage.getItem(DASH_HIDE_KEY)||"{}")[card])||[]}catch(e){return []}}
function dashSetHidden(card,keys){
  try{const all=JSON.parse(localStorage.getItem(DASH_HIDE_KEY)||"{}");all[card]=keys.slice(-300);localStorage.setItem(DASH_HIDE_KEY,JSON.stringify(all))}catch(e){}
}
/* rows -> the first DASH_SHOW not removed, and whether any of the fetched rows was removed */
function dashVisible(card,rows,key){const h=new Set(dashHidden(card));return {rows:rows.filter(r=>!h.has(key(r))).slice(0,DASH_SHOW),gone:rows.some(r=>h.has(key(r)))}}
const dashX=(card,key,what)=>`<button class="hw-x" type="button" data-dash-hide="${card}" data-key="${esc(key)}" title="Remove from the Dashboard (the log keeps it)" aria-label="Remove ${esc(what)} from the Dashboard">×</button>`;
document.addEventListener("click",e=>{
  const x=e.target.closest("[data-dash-hide]");if(!x)return;
  e.preventDefault();
  const card=x.dataset.dashHide;
  dashSetHidden(card,[...dashHidden(card),x.dataset.key]);
  const entry=DASH_EXTRA.find(([sel])=>sel==="#"+card);if(entry)loadDashCard(entry);
});
const actKey=r=>String(r.id),evKey=r=>[r.ts,r.action,r.target,r.username].join("|");
/* Recent activity: the four newest backup results (Activity Logs), failed ones with their reason */
const LOG_DOT={SUCCESS:"ok",UNCHANGED:"info",FAILED:"bad"};
function activityHTML(all){
  const {rows,gone}=dashVisible("activity",all,actKey);
  if(!rows.length)return noData(gone?"No new backup results":"No backup activity recorded yet");
  return `<ul class="dl hw-l">${rows.map(r=>`<li><a href="/logs"><i class="dot ${LOG_DOT[r.status]||""}" aria-hidden="true"></i><span class="nm"><b>${esc(r.name||r.ip||"Unnamed device")}</b><span>${r.name?esc(r.ip):""}</span>
    <small>${esc(LABEL[r.status]||"Not run")}${r.status==="FAILED"&&r.message?" · "+esc(r.message):""}</small></span><span class="when">${esc(fmtBdDateTime(r.ts))}</span></a>${dashX("activity",actKey(r),r.name||r.ip)}</li>`).join("")}</ul>`;
}
/* System events (administrators): the four newest entries of the audit trail; who did what to which target.
   The trail never records secrets; its free-text details are not shown here. */
function eventsHTML(all){
  const {rows,gone}=dashVisible("events",all,evKey);
  if(!rows.length)return noData(gone?"No new events":"No changes recorded yet");
  const what=a=>{const t=String(a||"-").replace(/^radius\./,"").replace(/[._]+/g," ");return t.charAt(0).toUpperCase()+t.slice(1)};
  return `<ul class="dl hw-l">${rows.map(r=>`<li><a href="/logs#auditPanel"><i class="dot ${r.area==="RADIUS"?"info":"idle"}" aria-hidden="true"></i><span class="nm"><b>${esc(what(r.action))}${r.target?" · "+esc(r.target):""}</b>
    <small>by ${esc(r.username||"System")}${r.area==="RADIUS"?" · RADIUS":""}${r.remote_addr?" · from "+esc(r.remote_addr):""}</small></span><span class="when">${esc(fmtBdDateTime(r.ts))}</span></a>${dashX("events",evKey(r),what(r.action))}</li>`).join("")}</ul>`;
}
/* Portal access (administrators): VAULT accounts by role, who is active, sign-ins and failures in 24 h, and the
   latest failed sign-ins (User Management has the full history) */
function portalHTML([users,sig]){
  const count=f=>users.filter(f).length,role=r=>fmtNum(count(u=>u.role===r)),s=sig.summary||{},fails=sig.rows||[];
  const kpi=(l,v,c,d)=>`<div class="kpi"><small>${l}</small><strong class="${c}">${v}</strong><span class="d">${d}</span></div>`;
  return `<div class="kpis">${kpi("Accounts",fmtNum(users.length),"",`${role("admin")} admin · ${role("operator")} operator · ${role("viewer")} viewer`)}
    ${kpi("Active now",fmtNum(count(u=>u.active&&u.online)),"g","Signed in with VAULT open")}
    ${kpi("Disabled",fmtNum(count(u=>!u.active)),"","Cannot sign in")}
    ${kpi("Sign-ins",fmtNum(s.signins_24h),"",`${fmtNum(s.accounts_24h)} different account${s.accounts_24h===1?"":"s"}`)}
    ${kpi("Failed sign-ins",fmtNum(s.failed_24h),s.failed_24h?"r":"g","Wrong password or unknown user")}</div>
    ${fails.length?`<h4><span>Latest failed sign-ins</span></h4><ul class="dl">${fails.map(r=>`<li><a href="/users"><i class="dot bad" aria-hidden="true"></i><span class="nm"><b>${esc(r.account||"-")}</b><span>${esc(r.ip||"-")}</span>${r.reason?`<small>${esc(r.reason)}</small>`:""}</span><span class="when">${esc(fmtBdDateTime(r.ts))}</span></a></li>`).join("")}</ul>`:""}`;
}
/* Active Sessions (administrators): one row per open session, user initials, device, where from, how long */
function sshHTML(x){
  if(!x.rows.length)return `<div class="ssh-empty"><i aria-hidden="true"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="14" rx="2"/><path d="m7 9 3 3-3 3M13 15h4"/></svg></i><b>No one is logged in</b><span>No user has an open session on a network device right now.</span></div>`;
  const dur=s=>s<60?"just now":s<3600?Math.floor(s/60)+" min":Math.floor(s/3600)+" h "+String(Math.floor(s%3600/60)).padStart(2,"0")+" m";
  const ini=u=>esc((u.match(/[a-z0-9]/gi)||["?"]).slice(0,2).join("").toUpperCase());
  return `<ul class="ssh-list">${x.rows.map(r=>`<li><a href="/radius/commands#session=${encodeURIComponent(r.key)}" title="Open this session in the Session Log: every command ${esc(r.user)} runs">
    <span class="ssh-av" aria-hidden="true">${ini(r.user)}<i></i></span>
    <span class="ssh-who"><b>${esc(r.user)}</b><span>${esc(r.device||r.ip)}${r.device&&r.device!==r.ip?` <em>${esc(r.ip)}</em>`:""}</span>
      ${r.from?`<small>from ${esc(r.from)}</small>`:""}</span>
    <span class="ssh-meta"><strong>${dur(r.for_s)}</strong><small>since ${esc(bdClock(r.since))}</small>${r.changes?`<span class="tagx warn">${fmtNum(r.changes)} change${r.changes===1?"":"s"}</span>`:r.commands?`<span class="tagx">${fmtNum(r.commands)} cmd${r.commands===1?"":"s"}</span>`:""}</span></a></li>`).join("")}</ul>${more(x.count,x.rows.length,"/radius/commands","sessions")}`;
}
function renderSsh(x){
  setHTML("#ssh",sshHTML(x));
  const lv=$("#sshLive");lv.hidden=!x.count;lv.querySelector("span").textContent=fmtNum(x.count)+" live";
  $("#sshSub").textContent=x.count?`${fmtNum(x.users)} user${x.users===1?"":"s"} on ${fmtNum(x.devices)} device${x.devices===1?"":"s"}`:"Logged in to a device now";
}
/* the card asks for itself every 10 s (the rest of the Dashboard every 30 s), so a new login shows quickly */
let sshTimer=0;
function sshPoll(on){
  clearInterval(sshTimer);if(!on)return;
  sshTimer=setInterval(async()=>{
    if(document.hidden||PAGE!=="dashboard")return;
    try{const r=await api("/api/dashboard/ssh");if(r.ssh)renderSsh(r.ssh)}catch(e){}
  },10000);
}
function accessHTML(x){
  const kpi=(label,val,cls,sub)=>`<div class="kpi"><small>${label}</small><strong class="${cls}">${val}</strong><span class="d">${sub}</span></div>`;
  return kpi("Login attempts",fmtNum(x.total),"","Accepted and rejected")
    +kpi("Accepted",fmtNum(x.accepted),"g",x.total?Math.round(x.accepted/x.total*100)+"% of attempts":"No attempts")
    +kpi("Rejected",fmtNum(x.rejected),x.rejected?"r":"g","Wrong password or no access")
    +kpi("Users",fmtNum(x.users),"","Different usernames")
    +(x.device_logging?kpi("Devices",fmtNum(x.devices),"","Logged in to"):"")
    +kpi("Outside allowed devices",fmtNum(x.violations),x.violations?"r":"g",x.violations?"Check Authentication Audit":"None");
}
/* Auto backup tile: the schedule and backup on configuration change, each shown when it is on */
function autoBackupKpi(d){
  const on=[];
  if(d.sched_on)on.push(["Scheduled",d.next_run?"next "+fmtBdDateTime(d.next_run):"waiting for the next run"]);
  if(d.change_on)on.push(["On change",`${d.change_wait_min} min after a configuration change`]);
  if(!on.length)return `<strong class="sm2">Off</strong><span class="d">Scheduled and on-change backups are off</span>`;
  const head=d.job_running?"Running now":on.map(o=>o[0]).join(" + ");
  return `<strong class="sm2 g">${esc(head)}</strong><span class="d ab-lines">${on.map(([k,v])=>`<span><b>${k}:</b> ${esc(v)}</span>`).join("")}</span>`;
}
let wasRunning=null;
function renderDashboard(d){
  if(wasRunning&&!d.job_running&&!manualJob)sfx.play("done");wasRunning=d.job_running;
  const ok=d.status.SUCCESS+d.status.UNCHANGED,last=d.ping[d.ping.length-1];
  const up24=d.ping.length?(d.ping.reduce((a,p)=>a+(p.total?p.up/p.total:0),0)/d.ping.length*100).toFixed(1)+"%":"-";
  const completed=Math.min(d.total, d.status.SUCCESS+d.status.UNCHANGED);
  const failed=d.status.FAILED||0, neverRun=d.status.NONE||0;
  const j=d.last_job,jc=(j&&j.counts)||{};
  const dur=s=>s==null?"":s<60?s+" s":s<3600?Math.round(s/60)+" min":(s/3600).toFixed(1)+" h";
  const lastRun=!j?"Never":!j.finished?"Running now":esc(fmtBdDateTime(j.started));
  const lastRunSub=!j?"No backup has run yet":!j.finished?`${fmtNum(j.done)} of ${fmtNum(j.total)} devices done`
    :`${fmtNum((jc.SUCCESS||0)+(jc.UNCHANGED||0))} ok · ${fmtNum(jc.FAILED||0)} failed${j.duration_s!=null?" · "+dur(j.duration_s):""}`;
  setHTML("#kpis",`<button type="button" class="kpi kpi-link" data-go="devices" aria-label="View all devices"><span class="kpi-top"><small>Total devices</small><span class="kpi-arrow" aria-hidden="true">↗</span></span><strong>${fmtNum(d.total)}</strong><span class="d">All configured devices</span></button>
   <div class="kpi"><small>Reachable (last ping)</small><strong class="g">${last?ofTotal(last.up,last.total):"-"}</strong><span class="d">${last&&last.avg_ms!=null?"Average ping "+last.avg_ms+" ms":"Reachable by ping"}</span></div>
   <div class="kpi"><small>Reachability, 24 h</small><strong>${up24}</strong><span class="d">Share of pings answered</span></div>
   <button type="button" class="kpi kpi-link${failed?" k-bad":""}" data-go="backups" aria-label="View backups"><span class="kpi-top"><small>Last backup OK</small><span class="kpi-arrow" aria-hidden="true">↗</span></span><strong class="${failed?"":"g"}">${ofTotal(completed,d.total)}</strong><span class="d">${failed||neverRun?`${fmtNum(failed)} failed · ${fmtNum(neverRun)} not run`:"Saved or unchanged"}</span></button>
   <button type="button" class="kpi kpi-link" data-go="jobs" aria-label="View backup jobs"><span class="kpi-top"><small>Last backup run</small><span class="kpi-arrow" aria-hidden="true">↗</span></span><strong class="sm2">${lastRun}</strong><span class="d">${lastRunSub}</span></button>
   ${document.body.classList.contains("r-admin")
     ?`<button type="button" class="kpi kpi-link" data-go="settings" aria-label="Automatic backup settings"><span class="kpi-top"><small>Auto backup</small><span class="kpi-arrow" aria-hidden="true">↗</span></span>${autoBackupKpi(d)}</button>`
     :`<div class="kpi"><small>Auto backup</small>${autoBackupKpi(d)}</div>`}`);
  const att=d.attention;if(att)att.unsaved=d.unsaved;
  setHTML("#age",ageHTML(d.age,d.total));
  if(d.rtt)d.rtt.slow_ms=d.slow_ms||200;
  setHTML("#rtt",rttHTML(d.rtt,d.ping_seconds));
  setHTML("#attention",attentionHTML(att,d.break_glass));
  const st=$("#dashStatus");
  if(st){const issues=att?(att.offline_count||0)+(att.failed_count||0)+(d.unsaved?d.unsaved.count:0)+(att.hardware?att.hardware.count:0)+(att.snmp_health?att.snmp_health.count:0)+(att.reboots?att.reboots.count:0)+(d.break_glass?d.break_glass.count:0)+(att.review?att.review.count:0):0;
    const online=last&&last.total?` · ${fmtNum(last.up)} of ${fmtNum(last.total)} online`:"";
    st.className="dash-status "+(!d.total?"idle":issues?"bad":"ok");
    st.textContent=!d.total?"No devices yet":issues?`${fmtNum(issues)} need attention${online}`:`All systems normal${online}`;
    st.hidden=false;}
  if(att)$("#attSub").textContent=(att.offline_count==null?"Failed backups, hardware & SNMP alerts, changes to review":"Down devices, failed backups, hardware & SNMP alerts, changes to review")+(d.break_glass?", logins without RADIUS":"")+(att.offline_count==null?" (ping not run yet)":"");
  const snCard=$("#snmpCard");
  if(snCard){const hasSnmp=!!(d.snmp&&d.snmp.polled>0);snCard.hidden=!hasSnmp;if(hasSnmp)setHTML("#dashSnmp",snmpOverviewHTML(d.snmp,d.total))}
  $("#sshCard").hidden=!d.ssh;$("#changesCard").hidden=!!d.ssh;
  if(d.ssh)renderSsh(d.ssh);else setHTML("#changes",changesHTML(d.changes));
  sshPoll(!!d.ssh);
  $("#accessCard").hidden=!d.access;
  if(d.access)setHTML("#access",accessHTML(d.access));
  setHTML("#chDays",barChart(d.days));
  setHTML("#chDonut",donut(d.status,d.total));
  setHTML("#chUp",lineChart(d.ping,d.ping_seconds));
  $("#upSub").textContent=d.ping_seconds?`Answering ping, last 24 hours, every ${d.ping_seconds} s`:"Ping monitor is off";
  const mx=Math.max(1,...d.vendors.map(v=>v[1]));
  setHTML("#chVendor",d.vendors.length?`<div class="hb">`+d.vendors.map(([n,c])=>`<div><span>${esc(n)}</span><div class="bar2"><i class="v-${slug(n)}" style="width:${c/mx*100}%"></i></div><b>${c}</b></div>`).join("")+`</div>`:noData("No devices yet"));
  const h=d.health||{},disk=h.disk||{};
  const fmtBytes=n=>{n=Number(n||0);if(n<1024)return n+" B";const u=["KB","MB","GB","TB"];let i=-1;do{n/=1024;i++}while(n>=1024&&i<u.length-1);return n.toFixed(1)+" "+u[i]};
  const diskLabel=disk.status==="critical"?"Critical":disk.status==="warning"?"Low space":disk.status==="ok"?"Healthy":"Unknown";
  const diskClass=disk.status==="critical"?"r":disk.status==="warning"?"sm2":"g";
  const keep=h.retention_months?h.retention_months+" months":"Forever",sl=h.syslog;
  setHTML("#systemHealth",`<div class="kpi" title="Warning below 15% free; critical below 5% or 2 GB"><small>Disk</small><strong class="${diskClass}">${esc(diskLabel)}${disk.used_percent==null?"":" · "+esc(disk.used_percent)+"% used"}</strong><span class="d">${disk.free_bytes?esc(fmtBytes(disk.free_bytes))+" free of "+esc(fmtBytes(disk.total_bytes)):"Could not read disk capacity"}</span></div>
   <div class="kpi"><small>Database size</small><strong>${h.database_bytes==null?"Unavailable":esc(fmtBytes(h.database_bytes))}</strong><span class="d">${esc(h.database_engine||"Database")}${h.database_name?" · "+esc(h.database_name):""} (data + indexes)</span></div>
   <div class="kpi"><small>Backup storage</small><strong class="${h.backup_dir_exists?"g":"r"}">${h.backup_dir_exists?"Available":"Missing"}</strong><span class="d">Configured backup directory</span></div>
   <div class="kpi"><small>Logs kept for</small><strong>${esc(keep)}</strong><span class="d">${h.retention_months?"Older logs and backups are deleted daily":"Nothing is deleted automatically"}</span></div>
   ${sl?`<div class="kpi"><small>Session Log receiver</small><strong class="${sl.running?"g":"r"}">${sl.running?"Running":sl.seen?"Not running":"Not set up"}</strong><span class="d">${sl.heartbeat?"Last report "+esc(fmtBdDateTime(sl.heartbeat)):"Receives device syslog"}</span></div>`:""}`);
  /* charts animate in on the first draw only; later 30-second refreshes update quietly (see app.css "Motion") */
  if(!renderDashboard.drawn){renderDashboard.drawn=true;setTimeout(()=>$("#dashboard")?.classList.add("charts-ready"),1600)}
}
