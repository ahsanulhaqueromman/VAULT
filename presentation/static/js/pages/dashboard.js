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
const dhakaClock=(seconds=false)=>new Intl.DateTimeFormat("en-US",{timeZone:"Asia/Dhaka",hour:"2-digit",minute:"2-digit",second:seconds?"2-digit":undefined}).format(new Date());
function updateDashboardHeader(now){
  $("#dashDate").dateTime=bdDateKey(now);
  $("#dashDate").textContent=now.toLocaleDateString("en-GB",{timeZone:"Asia/Dhaka",weekday:"long",day:"numeric",month:"long",year:"numeric"});
  const hour=Number(new Intl.DateTimeFormat("en-GB",{timeZone:"Asia/Dhaka",hour:"2-digit",hourCycle:"h23"}).format(now));
  $("#dashGreeting").textContent=hour<5?"Welcome back":hour<12?"Good morning":hour<17?"Good afternoon":"Good evening";
  $(".network-head").dataset.sky=hour<6||hour>=18?"night":hour<8||hour>=17?"twilight":"day";
}
function dashboardBrief(d){
  const a=d.attention;
  if(!d.total)return $("#dashEmptyAction")?"No devices yet. Add your first device in Device Inventory.":
    "No devices yet. Ask an administrator to populate Device Inventory.";
  if(!a)return "Device alerts are unavailable.";
  const offline=a.offline_count,failed=a.failed_count;
  if(offline||failed){
    const issues=[];
    if(offline)issues.push(`${fmtNum(offline)} device${offline===1?" is":"s are"} offline`);
    if(failed)issues.push(`${fmtNum(failed)} backup${failed===1?"":"s"} failed`);
    return issues.join(" and ")+".";
  }
  if(d.job_running)return "A backup is in progress.";
  const last=d.ping_seconds&&d.ping.at(-1);
  if(!d.ping_seconds)return "Ping monitoring is off.";
  if(!last?.total)return "Waiting for the first ping results.";
  return `${fmtNum(last.up)} of ${fmtNum(last.total)} devices responded to the last ping.`;
}
let dashboardRequest=0;
async function loadDashboardDad(request){
  const dad=$("#dashDad");
  if(!dad)return;
  const status=dad.querySelector("small"),risk=$("#dashDadRisk");
  dad.setAttribute("aria-busy","true");
  try{
    const counts=await api("/api/snmp/duplicate-counts?coverage=1");
    if(request!==dashboardRequest)return;
    const updating=counts.state==="pending";
    const coverage=counts.coverage, available=!updating&&coverage?.devices>0;
    const complete=available&&coverage.devices===coverage.total&&!coverage.pending_possible&&!coverage.authority_incomplete;
    risk.querySelector("strong").textContent=available?fmtNum(counts.risk):"—";
    $("#dashDadAll strong").textContent=available?fmtNum(counts.all):"—";
    dad.classList.toggle("issue",available&&counts.risk>0);
    dad.classList.toggle("healthy",complete&&counts.risk===0);
    dad.classList.toggle("pending",(!available||!complete)&&!(available&&counts.risk>0));
    const share=available&&counts.all?100*counts.risk/counts.all:0;
    const gauge=dad.querySelector(".stat-gauge");
    gauge.style.setProperty("--share",share+"%");
    gauge.textContent=!available?"—":share>0&&share<0.5?"<1%":dashboardPercent(share);
    status.textContent=updating?"Updating counts":!available?(coverage?.total===0?"No devices":"No current IP readings"):
      (coverage.pending_possible||coverage.authority_incomplete)?"Verification pending":
      `${fmtNum(coverage.devices)} of ${fmtNum(coverage.total)} devices checked`;
    status.hidden=Boolean(complete);
    dad.title=coverage?.analyzed_at?"Last analysis: "+new Intl.DateTimeFormat("en-GB",{timeZone:"Asia/Dhaka",day:"numeric",month:"short",year:"numeric",hour:"numeric",minute:"2-digit",hour12:true}).format(new Date(coverage.analyzed_at)).replace(/\b(am|pm)\b/gi,x=>x.toUpperCase())+" BDT":"";
  }catch{
    if(request!==dashboardRequest)return;
    dad.classList.remove("healthy","issue");
    dad.classList.add("pending");
    risk.querySelector("strong").textContent=$("#dashDadAll strong").textContent="—";
    const gauge=dad.querySelector(".stat-gauge");
    gauge.style.setProperty("--share","0%");
    gauge.textContent="—";
    status.textContent="Counts unavailable";
    status.hidden=false;
  }finally{
    if(request===dashboardRequest)dad.removeAttribute("aria-busy");
  }
}
async function loadDashboard(manual){
  const request=++dashboardRequest;
  clearTimeout(dashTimer);
  updateDashboardHeader(new Date());
  const btn=$o("#dashRefresh");if(manual===true)setBusy(btn,true);
  const extras=visibleDashCards().map(loadDashCard);
  extras.push(deviceTools.refresh(),loadDashboardDad(request));
  const sessionRequest=++sshRequest;
  clearTimeout(sshTimer);
  try{
    const d=await api("/api/dashboard");
    if(request!==dashboardRequest)return;
    if(sessionRequest===sshRequest)updateSessions(d.ssh,d.health?.syslog);
    renderDashboard(d);
    const ping=d.ping_seconds&&d.ping.at(-1)?.ts;
    const updated=dhakaClock(),lastPing=ping&&dashboardTime(ping);
    $("#dashBrief").textContent=dashboardBrief(d);
    const emptyAction=$("#dashEmptyAction");
    if(emptyAction)emptyAction.hidden=!!d.total;
    $("#dashPorts").classList.toggle("p",!!d.total||!emptyAction);
    $("#dashUpd").textContent="Updated "+updated+(lastPing&&lastPing!==updated?" · Last ping "+lastPing:"");
  }
  catch(e){
    if(request!==dashboardRequest)return;
    if(sessionRequest===sshRequest)updateSessions(null);
    const tile=$("#kpis .network-stat.backups");
    if(tile){
      tile.classList.remove("healthy","issue");
      tile.classList.add("idle");
      tile.querySelector(".stat-body").textContent="Verification unknown";
      tile.querySelector(".stat-gauge")?.remove();
    }
    setHTML("#age",noData("Verification unavailable. Refresh to check again."));
    $("#dashBrief").textContent="";
    $("#dashUpd").textContent="Refresh failed. Data may be stale.";
    toast(e.message,{type:"error",title:"Dashboard could not refresh"});
  }
  await Promise.allSettled(extras);
  if(request!==dashboardRequest)return;
  setBusy(btn,false);
  clearTimeout(dashTimer);     /* two loads can overlap (tab shown again, Refresh): keep one timer, not two chains */
  dashTimer=setTimeout(()=>{if(!document.hidden)loadDashboard()},30000);
}
if(PAGE==="dashboard")document.addEventListener("visibilitychange",()=>{if(!document.hidden)loadDashboard()});
$o("#dashRefresh").onclick=()=>loadDashboard(true);
const visibleDashCards=()=>DASH_EXTRA.filter(([sel])=>$(sel)?.closest(".network-view")?.hidden===false);
function showNetworkView(id){
  const view=document.getElementById(id);
  if(!view.hidden)return;
  document.querySelectorAll(".network-view").forEach(el=>el.hidden=el!==view);
  document.querySelectorAll(".network-tabs button").forEach(btn=>btn.setAttribute("aria-pressed",String(btn.getAttribute("aria-controls")===id)));
  visibleDashCards().forEach(loadDashCard);
  if(id==="hardwareView")renderUnpolled();
}
$(".network-tabs")?.addEventListener("click",e=>{
  const btn=e.target.closest("button");
  if(btn)showNetworkView(btn.getAttribute("aria-controls"));
});
$("#dashPorts")?.addEventListener("click",()=>deviceTools.ports());
$("#kpis")?.addEventListener("click",e=>{
  if(!e.target.closest("[data-hardware]"))return;
  showNetworkView("hardwareView");
  const btn=$('.network-tabs [aria-controls="hardwareView"]');
  btn.focus({preventScroll:true});
  btn.scrollIntoView({block:"start"});
});
const noData=t=>`<div class="nodata">${t}</div>`;
function barChart(days){
  const W=640,H=232,L=70,B=36,T=18,n=days.length,max=4*Math.ceil(Math.max(4,...days.map(d=>d.ok+d.same+d.bad))/4),bw=(W-L)/n;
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
  const paused=st.PAUSED||0;total-=paused;
  if(!total)return noData("All configuration backups are paused.");
  const parts=[["SUCCESS","Saved","var(--ok)"],["UNCHANGED","Unchanged","var(--info)"],["FAILED","Failed","var(--bad)"],["NONE","Not run","var(--idle)"]];
  const r=52,C=2*Math.PI*r;let off=0,arcs="";
  parts.forEach(([k,,c])=>{const v=st[k];if(!v)return;const len=v/total*C;arcs+=`<circle cx="70" cy="70" r="${r}" fill="none" stroke="${c}" stroke-width="18" stroke-dasharray="${len} ${C-len}" stroke-dashoffset="${-off}" transform="rotate(-90 70 70)"/>`;off+=len});
  const done=st.SUCCESS+st.UNCHANGED,pct=dashboardPercent(done/total*100);
  return `<div class="donut"><svg viewBox="0 0 140 140" width="150" height="150" role="img" aria-label="Most recent collection succeeded for ${pct} (${done} of ${total})"><circle cx="70" cy="70" r="${r}" fill="none" stroke="var(--line)" stroke-width="18"/>${arcs}
    <text x="70" y="68" text-anchor="middle" class="dn1">${pct}</text><text x="70" y="86" text-anchor="middle" class="ax">collected</text></svg>
    <ul>${parts.map(([k,l,c])=>`<li><i style="background:${c}"></i>${l}<b>${st[k]}</b></li>`).join("")}${paused?`<li>Paused <b>${fmtNum(paused)}</b></li>`:""}</ul></div>`;
}
let dashboardPing=[],dashboardInterval=0,dashboardTotal=null;
function renderNetworkTrend(){
  const latency=$("#trendMetric").value==="latency";
  const hours=Number($('.trend-period [aria-pressed="true"]').value);
  const cutoff=Date.now()-hours*3600000;
  const ping=hours===24?dashboardPing:dashboardPing.filter(p=>parseBdDate(p.ts)?.getTime()>=cutoff);
  const values=ping.map(p=>latency?p.avg_ms:p.total?100*p.up/p.total:null);
  const readings=dashboardTotal===0?[]:values.filter(Number.isFinite);
  const unit=latency?" ms":"%";
  const average=readings.length?readings.reduce((sum,n)=>sum+n,0)/readings.length:null;
  $("#trendAverage").textContent=average==null?"":average.toFixed(1)+unit;
  $("#upSub").textContent=(latency?"Average ping":"Average reachability")+" · Last "+hours+(hours===1?" hour":" hours")+(dashboardInterval?"":" · Monitor off");
  $("#trendSamples").textContent=fmtNum(readings.length)+(readings.length===1?" reading":" readings");
  $("#trendRange").textContent=readings.length>1?
    `Low ${Math.min(...readings).toFixed(1)}${unit}   High ${Math.max(...readings).toFixed(1)}${unit}`:"";
  if(readings.length)drawLineChart(ping,latency,values,readings);
  else setHTML("#chUp",noData(dashboardTotal===0?"No devices yet":!dashboardInterval?"Ping monitoring is off":dashboardPing.length?"No readings in this range":"Waiting for the first ping reading"));
}
$(".trend-period")?.addEventListener("click",e=>{
  const selected=e.target.closest("button");
  if(!selected)return;
  for(const button of e.currentTarget.querySelectorAll("button"))button.setAttribute("aria-pressed",String(button===selected));
  renderNetworkTrend();
});
$("#trendMetric")?.addEventListener("change",renderNetworkTrend);
function drawLineChart(ping,latency,values,readings){
  const W=640,H=212,L=74,B=34,T=16,n=ping.length;
  const max=latency?4*Math.ceil(Math.max(1,...readings)/4):100;
  const step=latency?max/4:Math.max(1,Math.ceil((100-Math.min(...readings))/4));
  const x=i=>L+(n>1?i/(n-1):.5)*(W-L-10);
  const y=v=>T+(H-T-B)*(max-v)/(4*step);
  let g="",line="",startX;
  for(let i=0;i<=4;i++){
    const v=max-i*step;
    g+=`<line x1="${L}" x2="${W}" y1="${y(v)}" y2="${y(v)}" class="gl"/><text x="${L-6}" y="${y(v)+5}" class="ax" text-anchor="end">${v}${latency?"":"%"}</text>`;
  }
  // Break the line where a sweep had no measurement.
  ping.forEach((p,i)=>{
    const v=values[i];
    if(!Number.isFinite(v))return;
    const px=x(i).toFixed(1),py=y(v).toFixed(1);
    if(!line)startX=px;
    line+=`${line?"L":"M"}${px} ${py} `;
    const end=!Number.isFinite(values[i+1]);
    if(end){
      g+=`<path d="${line}L${px} ${H-B} L${startX} ${H-B}Z" class="area" style="fill:url(#trendFill)"/><path d="${line}" class="ln" pathLength="1"/>`;
      g+=`<circle cx="${px}" cy="${py}" r="5" fill="var(--blue)" stroke="var(--panel)" stroke-width="2"/>`;
      line="";
    }
  });
  const ticks=n<9?[0,Math.floor(n/2),n-1]:[0,1,2,3,4].map(i=>Math.round(i*(n-1)/4));
  for(const i of new Set(ticks)){
    const minor=n>=9&&(i===ticks[1]||i===ticks[3]);
    g+=`<text x="${x(i)}" y="${H-7}" class="ax${minor?" minor-tick":""}" text-anchor="${n===1?"middle":i===0?"start":i===n-1?"end":"middle"}">${esc(bdClock(ping[i].ts))}</text>`;
  }
  const label=latency?"Average ping":"Reachability";
  setHTML("#chUp",`<svg viewBox="0 0 ${W} ${H}" tabindex="0" role="slider" aria-label="${label} by time"
      aria-valuemin="0" aria-valuemax="${n-1}" aria-valuenow="${n-1}" style="width:100%;height:auto">
    <defs><linearGradient id="trendFill" x2="0" y2="1">
      <stop stop-color="var(--blue)" stop-opacity=".24"/><stop offset="1" stop-color="var(--blue)" stop-opacity=".01"/>
    </linearGradient></defs>${g}
    <g class="trend-marker" visibility="hidden">
      <line y1="${T}" y2="${H-B}" stroke="var(--blue)" stroke-dasharray="4 4"/>
      <circle r="6" fill="var(--blue)" stroke="var(--panel)" stroke-width="2.5"/>
    </g></svg><div class="trend-tip" aria-hidden="true" hidden></div>`);

  const chart=$("#chUp svg"),marker=$("#chUp .trend-marker"),tip=$("#chUp .trend-tip");
  let index=n-1;
  function inspect(i,visible=true){
    index=Math.max(0,Math.min(n-1,i));
    const p=ping[index],value=values[index],known=Number.isFinite(value);
    const reading=known?(latency?value+" ms":value.toFixed(1)+"%"):"No reading";
    const detail=p.total?`${fmtNum(p.up)} of ${fmtNum(p.total)} online`:"";
    chart.setAttribute("aria-valuenow",index);
    chart.setAttribute("aria-valuetext",[fmtBdDateTime(p.ts),reading,detail].filter(Boolean).join(", "));
    tip.hidden=!visible;
    marker.setAttribute("visibility",visible?"visible":"hidden");
    if(!visible)return;
    marker.setAttribute("transform",`translate(${x(index)} 0)`);
    const dot=marker.querySelector("circle");
    dot.setAttribute("r",known?6:0);
    if(known)dot.setAttribute("cy",y(value));
    tip.innerHTML=`<span>${esc(bdClock(p.ts))}</span><b>${esc(reading)}</b>${detail}`;
    tip.classList.toggle("right",x(index)<W/2);
  }
  function point(e){
    const px=new DOMPoint(e.clientX,e.clientY).matrixTransform(chart.getScreenCTM().inverse()).x;
    const next=Math.round((px-L)/(W-L-10)*(n-1));
    if(next!==index||tip.hidden)inspect(next);
  }
  inspect(index,false);
  chart.onpointerdown=chart.onpointermove=point;
  chart.onpointerleave=e=>{if(e.pointerType!=="touch")inspect(index,false)};
  chart.onfocus=()=>inspect(index);
  chart.onblur=()=>inspect(index,false);
  chart.onkeydown=e=>{
    const target={ArrowLeft:index-1,ArrowRight:index+1,ArrowUp:index+1,ArrowDown:index-1,Home:0,End:n-1}[e.key];
    if(target!=null){e.preventDefault();inspect(target)}
    if(e.key==="Escape")inspect(index,false);
  };
}
/* one device row: coloured dot, name + IP (and the reason), time on the right; opens the device page */
const devRow=(d,kind,right,why,extra="",hash="")=>{const label=esc(d.name||d.ip),href=d.id?`/devices/${Number(d.id)}${hash}`:"/devices";
  const issue=d.issue?`<span class="issue-label">${esc(d.issue)}</span>`:"";
  return `<li><a href="${href}"><i class="dot ${kind}" aria-hidden="true"></i><span class="nm"><b>${label}${issue}</b><span>${d.name?esc(d.ip):""}${why?`${d.name?" · ":""}<em title="${esc(why)}">${esc(why)}</em>`:""}</span></span><span class="when">${right}</span></a>${extra}</li>`};
const more=(n,shown,href,what)=>n>shown?`<a class="dl-more" href="${href}">+ ${fmtNum(n-shown)} more ${what}</a>`:"";
/* 3700 -> "1 h 1 m"; seconds as a short duration */
const ago=s=>s<90?"1 min":s<3600?Math.round(s/60)+" min":s<86400?Math.floor(s/3600)+" h "+Math.floor(s%3600/60)+" m":Math.floor(s/86400)+" d "+Math.floor(s%86400/3600)+" h";
function recoveryHTML(r,total){
  if(!r||r.total!==total)return noData("Verification unknown. Refresh to check the current inventory.");
  const names={verified:"Verified",missing:"Missing",invalid:"Invalid",unverified:"No checksum",stale:"Check expired",unknown:"Unknown"};
  const checks=Object.entries(names).map(([key,name])=>
    '<li><span>'+name+'</span><b>'+fmtNum(r.counts[key])+'</b></li>').join("");
  const issues=r.issues.map(row=>devRow(row,"bad",names[row.state])).join("");
  const oldest=r.oldest_check?"Oldest passing check "+esc(fmtBdDateTime(r.oldest_check))+
    ". Oldest verified file "+esc(fmtBdDateTime(r.oldest_snapshot))+".":"No current passing checks.";
  return '<div class="age"><ul class="age-lg">'+checks+'</ul></div><p class="d">'+oldest+
    ' Checks expire after 30 minutes. File checks do not prove a device restore.</p>'+
    (issues?'<h3><span>Needs verification</span></h3><ul class="dl">'+issues+'</ul>':"");
}
/* Successful collections are history, independent of snapshot verification. */
function ageHTML(x,total){
  if(!total)return noData("No devices yet");
  const paused=x.paused||0;total-=paused;
  if(!total)return noData("All configuration backups are paused.");
  const pauseNote=paused?`<p class="d">${fmtNum(paused)} paused; excluded from collection and verification.</p>`:"";
  const parts=[["day","Last 24 h","ok"],["week","1 to 7 days","info"],["month","8 to 30 days","warn"],["older","Over 30 days","bad"],["never","No success logged","idle"]];
  const b=x.buckets,fresh=b.day+b.week;
  const bar=parts.map(([k,l,c])=>b[k]?`<i class="ag-${c}" style="width:${b[k]/total*100}%" title="${l}: ${fmtNum(b[k])}"></i>`:"").join("");
  const lg=parts.map(([k,l,c])=>`<li><i class="ag-${c}"></i><span>${l}</span><b>${fmtNum(b[k])}</b></li>`).join("");
  const rows=x.oldest.length?`<h3><span>Oldest collections</span></h3><ul class="dl">${x.oldest.map(r=>devRow(r,r.days==null||r.days>30?"bad":"warn",
    r.days==null?`<span class="tagx bad">No success logged</span>`:`${fmtNum(r.days)} day${r.days===1?"":"s"}`)).join("")}</ul>`:"";
  return pauseNote+recoveryHTML(x.recovery,total)+`<h3><span>Last successful collection</span></h3><div class="age"><div class="age-top"><strong>${dashboardPercent(fresh/total*100)}</strong><span>collected in the last 7 days</span></div>
    <div class="age-bar" role="img" aria-label="Collection age of ${fmtNum(total)} devices">${bar}</div><ul class="age-lg">${lg}</ul></div>${rows}`;
}
/* Response time: median, 95th percentile, how many are slow, and the slowest devices */
function rttHTML(r,monitorOn){
  if(!r)return noData(monitorOn?"Waiting for the first ping check.":"Ping monitoring is off.");
  if(!r.answered)return noData("No device answered the last ping check.");
  const st=(l,v,c,s)=>`<div><small>${l}</small><strong class="${c}">${v}</strong><span>${s}</span></div>`;
  const mx=Math.max(1,...r.slowest.map(d=>d.ms));
  const tone=ms=>ms>=r.slow_ms?"bad":ms>=r.slow_ms/2?"warn":"ok";
  return `<div class="rtt-st">${st("Median",r.median_ms+" ms","","half answer faster")}${st("95th percentile",r.p95_ms+" ms",r.p95_ms>=r.slow_ms?"r":"","19 in 20 answer faster")}
    ${st(`${r.slow_ms} ms or more`,fmtNum(r.slow),r.slow?"r":"g",`of ${fmtNum(r.answered)} answering`)}</div>
    ${r.slowest.length?`<h3><span>Slowest devices</span></h3><ul class="dl rtt-l">${r.slowest.map(d=>`<li><a href="/devices/${d.id}"><i class="dot ${tone(d.ms)}" aria-hidden="true"></i><span class="nm"><b>${esc(d.name||d.ip)}</b><span>${d.name?esc(d.ip):""}</span></span><span class="when"><span class="rtt-bar"><i class="ag-${tone(d.ms)==="ok"?"ok":tone(d.ms)}" style="width:${d.ms/mx*100}%"></i></span>${d.ms} ms</span></a></li>`).join("")}</ul>`:""}`;
}
/* one hardware alarm (power supply, fan, temperature, CPU from the device's syslog): since when, what, the
   device's own message; administrators can close one the device will not clear itself */
function hwRow(r,canDismiss){
  const why=r.label+(r.count>1?` · ${fmtNum(r.count)} times`:"")+(r.silenced?` · silenced${r.silenced_by?` by ${r.silenced_by}`:""}`:"")+(r.text?` · ${r.text}`:"");
  const extra=canDismiss?`<button class="hw-x" type="button" data-hw-dismiss="${r.id}" data-hw-what="${esc(r.label)} on ${esc(r.name||r.device_ip)}" title="Dismiss: use when the device will not say it is fine again" aria-label="Dismiss the ${esc(r.label)} alarm on ${esc(r.name||r.device_ip)}">×</button>`:"";
  return devRow({id:r.device_id,name:r.name,ip:r.device_ip,issue:r.issue},r.severity==="critical"?"bad":"warn",
    `<span title="Since ${esc(fmtBdDateTime(r.first_at))}, last ${esc(fmtBdDateTime(r.last_at))}">${esc(fmtBdDateTime(r.last_at))}</span>`,why,extra);
}
/* one login that did not go through RADIUS (a local account on the device): who, from where, when;
   administrators acknowledge it once they know why */
function bgRow(r){
  const extra=`<button class="hw-x" type="button" data-bg-ack="${r.id}" data-bg-what="${esc(r.username)} on ${esc(r.name||r.device_ip)}" title="Acknowledge: you know why this login happened" aria-label="Acknowledge the login of ${esc(r.username)} on ${esc(r.name||r.device_ip)}">×</button>`;
  return devRow({id:r.device_id,name:r.name,ip:r.device_ip,issue:r.issue},"bad",esc(fmtBdDateTime(r.at)),
    `Local account ${r.username}`+(r.source_ip?` from ${r.source_ip}`:""),extra);
}
/* one saved configuration change nobody has reviewed: when, what changed and who (Session Log);
   operators open the diff and mark it reviewed */
function rvRow(r,can){
  const extra=`<span class="rv-acts">${r.previous?`<button class="link op" type="button" data-rv-diff data-d="${esc(r.name)}" data-a="${esc(r.previous)}" data-b="${esc(r.file)}">Diff</button>`:"Previous version expired"}${can?`<button class="hw-x rv-ok" type="button" data-rv-ok="${r.id}" title="Mark reviewed" aria-label="Mark the change on ${esc(r.name||r.ip)} reviewed">✓</button>`:""}</span>`;
  return devRow({id:r.device_id,name:r.name,ip:r.ip,issue:r.issue},"warn",esc(fmtBdDateTime(r.at)),
    r.what+(r.changed_by?` · by ${r.changed_by}`:""),extra);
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
  const extra=canAck?`<button class="hw-x rv-ok" type="button" data-rb-ack="${r.device_id}" title="Acknowledge reboot" aria-label="Acknowledge reboot on ${esc(r.name||r.ip)}">✓</button>`:"";
  return devRow({id:r.device_id,name:r.name,ip:r.ip,issue:r.issue},"warn",esc(fmtBdDateTime(r.reboot_detected_at)),detail,extra,"#snmp");
}
/* one SNMP Power Supply, CPU, or High Temperature alert */
function snmpHealthRow(r){
  const tags=[];
  if(r.psu_alert_open)tags.push(`PSU ${r.psu_on}/${r.psu_total} ON (${r.psu_down} down)`);
  const visibility=r.stack_source==="css-presence";
  if(r.slot_alert_open)tags.push(`${visibility?`CSS frames ${r.slot_on}/${r.slot_total} present (${r.slot_down} missing from inventory; physical health not reported)`:`Slots ${r.slot_on}/${r.slot_total} OK (${r.slot_down} down)`}${r.stack_status==="UNAVAILABLE"&&r.last_status!=="FAILED"?" · last-known stack state; latest stack read unavailable":""}`);
  if(r.cpu_alert_open&&r.cpu_percent==null)tags.push("CPU alert open · reading unavailable");
  if(r.temp_alert_open&&r.temperature_c==null)tags.push("Temperature alert open · reading unavailable");
  if(r.cpu_alert_open&&r.cpu_percent!=null)tags.push(`CPU ${r.cpu_percent}%`);
  if(r.temp_alert_open&&r.temperature_c!=null)tags.push(`Temp ${r.temperature_c}°C`);
  const extra=[r.psu_alert_open&&r.psu_detail,r.slot_alert_open&&r.slot_detail,r.temp_alert_open&&r.temperature_detail].filter(Boolean).join(" · ");
  const detail=(r.last_status==="FAILED"?"Last-known values; latest poll failed · ":"")+tags.join(" · ")+(extra?` · ${extra}`:"");
  return devRow({id:r.device_id,name:r.name,ip:r.ip,issue:r.issue},(r.psu_alert_open||(r.slot_alert_open&&!visibility)||r.temp_alert_open)?"bad":"warn",r.last_poll_at?esc(fmtBdDateTime(r.last_poll_at)):"",detail,"","#snmp");
}
const failedPollLabel=n=>`${fmtNum(n)} failed poll${n===1?"":"s"}`;
function snmpOverviewHTML(s,totalDevices){
  if(!s||!s.polled)return "";
  const kpi=(label,val,cls,sub)=>`<div class="kpi"><small>${label}</small><strong class="${cls}">${val}</strong><span class="d">${sub}</span></div>`;
  const monSub=s.failed?failedPollLabel(s.failed):`${fmtNum(s.polled)} polled · responding OK`;
  const peakVal=`${s.max_temp_c!=null?s.max_temp_c+"°C":"-"} · ${s.max_cpu_percent!=null?s.max_cpu_percent+"%":"-"}`;
  const alertDevs=(s.temp_alert_devices||0)+(s.cpu_alert_devices||0);
  const peakCls=alertDevs?"r":(s.max_temp_c!=null||s.max_cpu_percent!=null?"":"");
  const peakSub=(alertDevs?`${s.temp_alert_devices?fmtNum(s.temp_alert_devices)+" high temp":""}${s.temp_alert_devices&&s.cpu_alert_devices?" · ":""}${s.cpu_alert_devices?fmtNum(s.cpu_alert_devices)+" high CPU":""}`:(s.max_temp_c==null&&s.max_cpu_percent==null?"No current sensor readings":"Within normal range"))+(s.failed?` · ${failedPollLabel(s.failed)} excluded`:"");
  const portPct=s.ports_total?Math.round(s.ports_up/s.ports_total*100):0;
  const portSub=(s.ports_total?`${fmtNum(s.ports_down)} Down · ${portPct}% active links`:"No current interface counts")+(s.failed?` · ${failedPollLabel(s.failed)} excluded`:"");

  const hotRows=(s.hottest||[]).map(r=>{
    const cls=r.temp_alert_open?"bad":(r.temperature_c>=55?"warn":"ok");
    return devRow({id:r.device_id,name:r.name,ip:r.ip},cls,`<span class="snmp-pill ${cls}"><i></i>${r.temperature_c}&deg;C</span>`,r.model_name||"","","#snmp");
  }).join("");
  const busyRows=(s.busiest||[]).map(r=>{
    const cls=r.psu_alert_open?"bad":(r.cpu_alert_open?"warn":"ok");
    const bits=[];
    if(r.psu_total>0)bits.push(`PSU ${fmtNum(r.psu_on)}/${fmtNum(r.psu_total)}`);
    if(r.cpu_percent!=null)bits.push(`CPU ${r.cpu_percent}%`);
    const right=`<span class="snmp-pill ${cls}"><i></i>${esc(bits.join(" · ")||"OK")}</span>`;
    return devRow({id:r.device_id,name:r.name,ip:r.ip},cls,right,r.model_name||"","","#snmp");
  }).join("");

  return `<div class="kpis dash-snmp-kpis">
    ${kpi("SNMP monitored",ofTotal(s.ok,totalDevices||s.polled),s.failed?"":"g",monSub)}
    ${kpi("Peak Temp &amp; CPU",peakVal,peakCls,peakSub)}
    ${kpi("Physical ports",s.ports_total?`${fmtNum(s.ports_up)} Up`:"-",s.ports_total?(s.ports_up?"g":""):"",portSub)}
  </div>
  ${(hotRows||busyRows)?`<div class="dash-snmp-lists">
    <div class="dash-snmp-col"><h3><span>Hottest devices</span></h3>${hotRows?`<ul class="dl">${hotRows}</ul>`:noData("No temperature sensors reported")}</div>
    <div class="dash-snmp-col"><h3><span>CPU &amp; PSU watch</span></h3>${busyRows?`<ul class="dl">${busyRows}</ul>`:noData("No CPU or PSU telemetry yet")}</div>
  </div>`:""}`;
}
// Each source supplies its newest rows and full open count. Filter before taking
// the latest six so a busy group cannot make the other filters disappear.
function renderAlertPanel(d){
  const a=d.attention,bg=d.break_glass;
  const filter=$("#alertFilter"),status=$("#dashStatus"),limit=a?.limit||6;

  const sources=[];
  function add(group,issue,data,time,draw,action=""){
    if(data?.count)sources.push({group,issue,...data,time,draw,action});
  }
  if(a){
    const hw=a.hardware,rv=a.review,rb=a.reboots;
    add("Network","Offline now",{rows:a.offline,count:a.offline_count},"ts",
      r=>devRow(r,"bad",`<span class="tagx bad">${r.down_s?"Down "+ago(r.down_s):"Offline"}</span>`),
      a.offline_count>1?`<a class="link" href="/devices?filter=offline">All offline (${fmtNum(a.offline_count)})</a>`:"");
    // The API already separates the three routine local accounts before counting and paging.
    add("Access","Login without RADIUS",bg,"at",bgRow);
    add("Hardware","Hardware alarm",hw,"last_at",r=>hwRow(r,hw.can_dismiss));
    add("Hardware","Hardware health",a.snmp_health,"last_poll_at",snmpHealthRow);
    add("Hardware","Unexpected reboot",rb,"reboot_detected_at",r=>rbRow(r,rb.can_ack),
      rb?.can_ack&&rb.count>1?`<button class="link" type="button" data-rb-all="${rb.count}">Acknowledge all reboots (${fmtNum(rb.count)})</button>`:"");
    add("Backups","Change to review",rv,"at",r=>rvRow(r,rv.can_review),
      rv?.can_review&&rv.count>1?`<button class="link" type="button" data-rv-all="${rv.count}">Mark all reviewed (${fmtNum(rv.count)})</button>`:"");
    add("Backups","Last backup failed",{rows:a.failed,count:a.failed_count},"ts",
      r=>devRow(r,"bad",esc(fmtBdDateTime(r.ts)),r.message&&backupMessage(r.message)),
      a.failed_count>1?`<a class="link" href="/devices?filter=failed">All failed backups (${fmtNum(a.failed_count)})</a>`:"");
    add("Backups","Changed since backup",d.unsaved,"ts",
      r=>devRow(r,"warn",esc(fmtBdDateTime(r.ts))+changeBackupTag(r.backup),"by "+r.user));
  }

  const open=sources.reduce((sum,source)=>sum+source.count,0);
  const jump=$("#alertsJump");
  jump.hidden=!open;
  jump.textContent=open?`${fmtNum(open)} alert${open===1?"":"s"}`:"";
  const options=[new Option("All alerts","")];
  for(const group of new Set(sources.map(s=>s.group))){
    const members=sources.filter(s=>s.group===group);
    const count=members.reduce((sum,s)=>sum+s.count,0);
    options.push(new Option(`${group} (${fmtNum(count)})`,group));
    if(members.length>1&&count>limit){
      for(const s of members)options.push(new Option(`${s.issue} (${fmtNum(s.count)})`,s.issue));
    }
  }
  const previous=filter.value;
  if(options.some((opt,i)=>opt.text!==filter.options[i]?.text)||filter.length!==options.length){
    filter.replaceChildren(...options);
    filter.value=options.some(opt=>opt.value===previous)?previous:"";
  }
  filter.hidden=options.length<=2;

  function drawAlerts(){
    const selected=filter.value;
    const active=sources.filter(s=>!selected||s.group===selected||s.issue===selected);
    const count=active.reduce((sum,s)=>sum+s.count,0);
    const items=active.flatMap(s=>s.rows.map(r=>({source:s,row:r,at:r[s.time]||""})));
    // API times are all Bangladesh-local YYYY-MM-DD HH:MM:SS. Undated rows sort last.
    items.sort((x,y)=>x.at===y.at?0:x.at>y.at?-1:1);
    const latest=items.slice(0,limit);
    const rows=latest.map(({source,row})=>source.draw({...row,issue:source.issue})).join("");
    const actions=active.map(s=>s.action).filter(Boolean);
    const retries=a?.retry_count&&(!selected||selected==="Backups"||selected==="Last backup failed");
    if(retries)actions.push(`<a class="link" href="/jobs">${fmtNum(a.retry_count)} scheduled for automatic retry</a>`);
    const empty=!a?noData("Alert data unavailable"):!d.total?noData("Device alerts will appear here once monitoring starts."):
      `<div class="allgood"><i aria-hidden="true"></i><b>No active alerts</b><span>${a.offline_count==null?"No recent ping data.":"No issues reported by current checks."}</span></div>`;
    setHTML("#attention",rows?`<ul class="dl hw-l">${rows}</ul>`:empty);
    setHTML("#alertActions",actions.join(""));
    status.className="dash-status "+(count?"bad":!d.total||!a?"idle":"ok");
    status.textContent=count?`${count>limit?"Latest "+limit+" of ":""}${fmtNum(count)} open`:
      !a?"Unavailable":!d.total?"No devices":"All clear";
    status.hidden=false;
  }
  filter.onchange=()=>{drawAlerts();$("#attention").scrollTop=0};
  drawAlerts();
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
    <small>${esc(LABEL[r.status]||"Not run")}${r.status==="FAILED"&&r.message?" · "+esc(backupMessage(r.message)):""}</small></span><span class="when">${esc(fmtBdDateTime(r.ts))}</span></a>${dashX("activity",actKey(r),r.name||r.ip)}</li>`).join("")}</ul>`;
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
    ${fails.length?`<h3><span>Latest failed sign-ins</span></h3><ul class="dl">${fails.map(r=>`<li><a href="/users"><i class="dot bad" aria-hidden="true"></i><span class="nm"><b>${esc(r.account||"-")}</b><span>${esc(r.ip||"-")}</span>${r.reason?`<small>${esc(r.reason)}</small>`:""}</span><span class="when">${esc(fmtBdDateTime(r.ts))}</span></a></li>`).join("")}</ul>`:""}`;
}
function dashboardTime(ts){
  return ts?.slice(0,10)===bdDateKey(new Date())?bdClock(ts):fmtBdDateTime(ts);
}
/* Open device sessions are inferred from Session Log and accounting events. */
function sshHTML(x){
  if(!x?.rows.length)return "";
  const duration=s=>s<60?"<1 min":s<3600?Math.floor(s/60)+" min":Math.floor(s/3600)+" h "+Math.floor(s%3600/60)+" min";
  const rows=x.rows.map(r=>{
    const user=r.user||"Unknown user";
    const initials=(user.match(/[a-z0-9]/gi)||["?"]).slice(0,2).join("").toUpperCase();
    return `<li data-key="${esc(r.key)}"><a href="/radius/commands#session=${encodeURIComponent(r.key)}">
      <span class="ssh-av" aria-hidden="true">${initials}</span>
      <span class="session-user"><b>${esc(user)}</b><small>${r.from?"From "+esc(r.from):"Source unknown"}</small></span>
      <span class="session-device"><b>${esc(r.device||r.ip)}</b>${r.device&&r.device!==r.ip?`<small>${esc(r.ip)}</small>`:""}</span>
      <span class="session-time"><b>${esc(duration(r.for_s))}</b><small>Since ${esc(dashboardTime(r.since))}</small></span>
      <span class="session-activity"><b>${fmtNum(r.commands)} cmd${r.changes?` &middot; <em>${fmtNum(r.changes)} change${r.changes===1?"":"s"}</em>`:""}</b>
        <small>Last event ${esc(dashboardTime(r.last))}</small></span>
    </a></li>`;
  });
  return `<ul class="ssh-list">${rows.join("")}</ul>${more(x.count,x.rows.length,"/radius/commands","sessions")}`;
}
let sshTimer=0,sshRequest=0,sessionReceiver;
function updateSessions(x,receiver=sessionReceiver){
  if(!$("#sshCard"))return;
  sessionReceiver=receiver;
  const live=$("#sshLive"),sub=$("#sshSub");
  const stopped=receiver?.running===false;
  live.hidden=!x?.count||stopped;
  live.querySelector("span").textContent=x?fmtNum(x.count)+" live":"";
  const summary=!x?"Session data unavailable":!x.count?"No active sessions reported":
    `${fmtNum(x.users)} user${x.users===1?"":"s"} on ${fmtNum(x.devices)} device${x.devices===1?"":"s"}`;
  sub.textContent=summary+(stopped?" \u00b7 Log receiver offline":x?" \u00b7 Checked "+dhakaClock(true):"");
  sub.classList.toggle("session-warning",!x||stopped);
  setHTML("#ssh",sshHTML(x));
  // The full dashboard already supplies a snapshot. Only fetch between its refreshes.
  clearTimeout(sshTimer);
  sshTimer=setTimeout(async()=>{
    if(document.hidden||PAGE!=="dashboard")return;
    const request=++sshRequest;
    let snapshot=null;
    try{snapshot=(await api("/api/dashboard/ssh")).ssh}
    catch{/* Show unavailable instead of leaving an old session marked live. */}
    if(request===sshRequest)updateSessions(snapshot);
  },10000);
}
function accessHTML(x){
  const kpi=(label,val,cls,sub)=>`<div class="kpi"><small>${label}</small><strong class="${cls}">${val}</strong><span class="d">${sub}</span></div>`;
  return kpi("Login attempts",fmtNum(x.total),"","Accepted and rejected")
    +kpi("Accepted",fmtNum(x.accepted),"g",x.total?Math.round(x.accepted/x.total*100)+"% of attempts":"No attempts")
    +kpi("Rejected",fmtNum(x.rejected),x.rejected?"r":"g","Wrong password or no access")
    +kpi("Users",fmtNum(x.users),"","Different usernames")
    +(x.device_logging?kpi("Devices",fmtNum(x.devices),"","Logged in to"):"")
    +(x.violations==null?kpi("Outside allowed devices","—","","Check unavailable")
      :kpi("Outside allowed devices",fmtNum(x.violations),x.violations?"r":"g",x.violations?"Check Authentication Audit":"None"));
}
/* Show the latest run separately from the current schedule. */
function backupOverview(d) {
  const job=d.last_job, counts=job?.counts||{};
  const good=(counts.SUCCESS||0)+(counts.UNCHANGED||0);
  const total=job?.total||0;
  const failed=counts.FAILED||0;
  const percent=n=>total?Math.min(100,100*n/total):0;
  const next=d.sched_on?(d.next_run?esc(fmtBdDateTime(d.next_run)):"Pending"):"Off";
  const duration=job?.duration_s;
  const details=[
    job&&!job.finished&&`${fmtNum(job.done)} of ${fmtNum(total)} processed`,
    job?.unattempted&&`${fmtNum(job.unattempted)} without a recorded result`,
    counts.CANCELLED&&`${fmtNum(counts.CANCELLED)} cancelled`,
    job?.finished&&duration!=null&&(duration<60?`Duration ${duration} s`:`Duration ${Math.round(duration/60)} min`)
  ].filter(Boolean);
  return `<div class="run-summary">
    <div class="run-ring" style="--good:${percent(good)}%;--done:${percent(good+failed)}%">
      <strong>${total?dashboardPercent(percent(good)):"&mdash;"}</strong><small>${total?"Collected":"No results"}</small>
    </div>
    <div class="run-info">
      <b>${!job?"No runs yet":job.unattempted?"Last run interrupted":job.finished?"Last run":"In progress"}</b>
      <span>${job?esc(fmtBdDateTime(job.started)):!d.total?"No devices yet":"Waiting for the first backup"}</span>
      ${total?`<div class="run-results"><span>${fmtNum(good)} successful</span><span>${fmtNum(failed)} failed</span></div>`:""}
      ${details.length?`<small>${details.join(" &middot; ")}</small>`:""}
    </div>
  </div>
  <div class="run-details">
    <div class="run-label"><b>Next scheduled run</b><span>${next}</span></div>
    <div class="run-label"><b>On change</b><span>${d.change_on?`After ${fmtNum(d.change_wait_min)} min`:"Off"}</span></div>
  </div>
  <div class="run-links"><a href="${d.status.FAILED?'/devices?filter=failed':'/backups'}" class="link">${d.status.FAILED?"View failed devices":"View backups"}</a>
    ${document.body.classList.contains("r-admin")?'<a href="/settings" class="link">Edit schedule</a>':""}
  </div>`;
}
const dashboardIcons={
  inventory:"M4 4h16q1 0 1 1v4q0 1-1 1H4q-1 0-1-1V5q0-1 1-1ZM4 14h16q1 0 1 1v4q0 1-1 1H4q-1 0-1-1v-4q0-1 1-1ZM7 7h.01M7 17h.01",
  ping:"M2 12h5l3-9 4 18 3-9h5",
  power:"M13 2 4 14h7l-1 8 10-13h-8z",
  backups:"M12 2 3 6v5q0 7 9 11 9-4 9-11V6zM8 12l3 3 5-6"
};
// A partial run must never be labelled 100% successful.
const dashboardPercent=p=>(p>=100?100:Math.min(99,Math.round(p)))+"%";
function networkStat(icon,label,value,note,tone,href,fraction){
  const tag=href?"a":"button";
  const percent=Number.isFinite(fraction)?Math.min(100,Math.max(0,fraction*100)):null;
  const gauge=percent==null?"":`<span class="stat-gauge" aria-hidden="true" style="--share:${percent}%">${esc(dashboardPercent(percent))}</span>`;
  return `<${tag} class="network-stat ${icon} ${tone}" ${href?`href="${href}"`:'type="button" data-hardware'}>
    <span class="stat-icon" aria-hidden="true"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linejoin="round" stroke-linecap="round" stroke-width="1.8"><path d="${dashboardIcons[icon]}"/></svg></span>
    <span class="stat-title">${label}</span>
    <svg class="stat-arrow" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 19 19 5M6 5h13v13"/></svg>
    <span class="stat-body"><strong>${value}</strong><span class="stat-note">${note}</span></span>${gauge}
  </${tag}>`;
}
function networkStats(d){
  const last=d.ping_seconds&&d.ping.at(-1);
  const sn=d.snmp||{};
  const offline=last?last.total-last.up:0;
  const onlineNote=!d.total?"No devices":!d.ping_seconds?"Ping monitor off":!last?.total?"Awaiting ping":offline?`${fmtNum(offline)} offline`:
    last.avg_ms==null?"All reachable":`${esc(last.avg_ms)} ms avg. ping`;
  const psuNote=(!sn.psu_total?"No readings":sn.psu_down?`${fmtNum(sn.psu_down)} PSU down`:"All reported units on")+(sn.failed?` · ${failedPollLabel(sn.failed)} excluded`:"");
  const vendors=d.vendors.length;
  const eligible=d.total-(d.age?.paused||0),r=d.age?.recovery,c=r?.total===eligible?r.counts:null;
  const old=c&&(d.age.buckets?.older||d.age.buckets?.month||d.age.buckets?.never);
  const note=!d.total?"No devices":!eligible?"All backups paused":!c?"Verification unknown":
    c.missing+c.invalid?fmtNum(c.missing+c.invalid)+" missing or invalid":
    c.stale?fmtNum(c.stale)+" expired checks":c.unknown+c.unverified?fmtNum(c.unknown+c.unverified)+" not verified":
    old?"Check collection age":"Checked within 30 min";
  const pausedNote=d.age?.paused?` &middot; ${fmtNum(d.age.paused)} paused`:"";
  return networkStat("inventory","Total devices",fmtNum(d.total),`${fmtNum(vendors)} vendor${vendors===1?"":"s"}`,"","/devices")
    +networkStat("ping","Online",last?.total?ofTotal(last.up,last.total):"&mdash;",onlineNote,!last?.total?"idle":offline?"issue":"healthy",!last?.total?"/devices":offline?"/devices?filter=offline":"/devices?filter=online",last?.total?last.up/last.total:null)
    +networkStat("power","Power supplies",sn.psu_total?ofTotal(sn.psu_on,sn.psu_total):"&mdash;",psuNote,!sn.psu_total?"idle":sn.psu_down?"issue":sn.failed?"pending":"healthy",null,sn.psu_total?sn.psu_on/sn.psu_total:null)
    +networkStat("backups","Verified snapshots",eligible&&c?ofTotal(c.verified,eligible):"&mdash;",note+pausedNote,
      !eligible||!c?"idle":c.missing+c.invalid?"issue":c.verified<eligible||old?"pending":"healthy",
      "/backups",eligible&&c?c.verified/eligible:null);
}
// The dashboard includes the first page. Only fetch other pages when Hardware is open.
let unpolledFirst=null,unpolledRequest=0;
async function renderUnpolled(){
  const request=++unpolledRequest;
  if($("#hardwareView").hidden)return;
  if(!unpolledFirst)return setHTML("#snmpUnpolled",noData("SNMP polling data unavailable"));
  const page=PAGES.snmpUnpolled,size=SIZES.snmpUnpolled;
  try{
    const result=page===1&&size===unpolledFirst.size?unpolledFirst:
      await api(`/api/snmp/unpolled?page=${page}&size=${size}`);
    if(request!==unpolledRequest)return;
    PAGES.snmpUnpolled=result.page;
    const list=result.rows.map(d=>devRow(d,d.poll_failed?"bad":"warn",
      d.poll_failed?'<span class="tagx bad">Poll failed</span>':"Never polled","","","#snmp")).join("");
    const pager=result.pages>1||result.size!==PAGE_SIZES[0]?pagerBar("snmpUnpolled",result):"";
    setHTML("#snmpUnpolled",list?`<ul class="dl">${list}</ul>${pager}`:
      noData("No failed or pending SNMP polls"));
  }catch(e){
    if(request===unpolledRequest)setHTML("#snmpUnpolled",errorState("Could not load SNMP poll status",e));
  }
}
function monitoringDetails(d){
  const s=d.snmp||{},u=s.unpolled,b=d.age?.buckets;
  const reading=(id,title,value,hint,warn=false)=>`<button type="button" aria-controls="${id}">
    <span>${title}</span><strong>${value}</strong><small class="${warn?"reading-warn":""}">${hint}</small></button>`;
  const peak=[s.max_cpu_percent!=null&&`${esc(s.max_cpu_percent)}% CPU`,s.max_temp_c!=null&&`${esc(s.max_temp_c)}&deg;C`].filter(Boolean);
  const pollHint=s.failed?failedPollLabel(s.failed):!s.polled?"No readings":`${fmtNum(s.ok)} devices responding`;
  const eligible=d.total-(d.age?.paused||0);
  const ageNote=b?[b.month+b.older&&`${fmtNum(b.month+b.older)} over 7 days old`,b.never&&`${fmtNum(b.never)} without a collection`].filter(Boolean).join(" &middot; "):"";
  const first=u?.rows?.[0];
  const failedBadge=s.failed?` <span class="tagx bad">${fmtNum(s.failed)} failed</span>`:"";
  const unpolledNote=!d.total?"No devices":!u?"Unavailable":!first?"None pending":
    `<span class="reading-device"><b>${esc(first.name||first.ip)}</b>${u.total>1?`<span>+ ${fmtNum(u.total-1)} more</span>`:""}</span>`;
  return reading("dashSnmp","Physical ports",s.ports_total?ofTotal(s.ports_up,s.ports_total)+" up":"&mdash;",
    (s.ports_total?fmtNum(s.ports_down)+" down":"No current port readings")+(s.failed?` · ${failedPollLabel(s.failed)} excluded`:""),!!s.failed)
    +reading("dashSnmp","Hardware peaks",peak.join(" &middot; ")||"&mdash;",pollHint,s.failed)
    +reading("snmpUnpolled","SNMP not polled",u?`${fmtNum(u.total)} device${u.total===1?"":"s"}${failedBadge}`:"&mdash;",unpolledNote,u?.total)
    +reading("age","Collected in 7 days",eligible&&b?ofTotal(b.day+b.week,eligible):"&mdash;",
      !d.total?"No devices":!eligible?"All backups paused":!b?"Unavailable":ageNote||"All recently collected",!!ageNote);
}
$("#networkReadings")?.addEventListener("click",e=>{
  const btn=e.target.closest("button");
  if(!btn)return;
  const target=document.getElementById(btn.getAttribute("aria-controls"));
  if(target.id==="snmpUnpolled"&&PAGES.snmpUnpolled!==1){
    PAGES.snmpUnpolled=1;
    if(!$("#hardwareView").hidden)renderUnpolled();
  }
  showNetworkView(target.closest(".network-view").id);
  const card=target.closest(".card");
  card.tabIndex=-1;
  card.focus({preventScroll:true});
  card.scrollIntoView({block:"start"});
});
let wasRunning=null;
function renderDashboard(d){
  if(wasRunning&&!d.job_running&&!manualJob)sfx.play("done");wasRunning=d.job_running;
  setHTML("#dashBackup",backupOverview(d));
  setHTML("#networkStats",networkStats(d));
  setHTML("#age",ageHTML(d.age,d.total));
  if(d.rtt)d.rtt.slow_ms=d.slow_ms||200;
  setHTML("#rtt",rttHTML(d.rtt,d.ping_seconds));
  setHTML("#networkReadings",monitoringDetails(d));
  renderAlertPanel(d);
  setHTML("#dashSnmp",snmpOverviewHTML(d.snmp,d.total)||noData("No hardware readings yet"));
  unpolledFirst=d.snmp?.unpolled;
  renderUnpolled();
  setHTML("#changes",changesHTML(d.changes));
  $("#accessCard").hidden=!d.access;
  if(d.access)setHTML("#access",accessHTML(d.access));
  setHTML("#chDays",barChart(d.days));
  setHTML("#chDonut",donut(d.status,d.total));
  dashboardPing=d.ping;
  dashboardTotal=d.total;
  dashboardInterval=d.ping_seconds;
  renderNetworkTrend();
  const mx=Math.max(1,...d.vendors.map(v=>v[1]));
  setHTML("#chVendor",d.vendors.length?`<div class="hb">`+d.vendors.map(([n,c])=>`<div><span>${esc(n)}</span><div class="bar2"><i class="v-${slug(n)}" style="width:${c/mx*100}%"></i></div><b>${c}</b></div>`).join("")+`</div>`:noData("No devices yet"));
  const h=d.health||{},disk=h.disk||{};
  const fmtBytes=n=>{n=Number(n||0);if(n<1024)return n+" B";const u=["KB","MB","GB","TB"];let i=-1;do{n/=1024;i++}while(n>=1024&&i<u.length-1);return n.toFixed(1)+" "+u[i]};
  $("#systemWarning").hidden=!(["critical","warning"].includes(disk.status)||h.backup_dir_exists===false||h.syslog?.running===false);
  const diskLabel=disk.status==="critical"?"Critical":disk.status==="warning"?"Low space":disk.status==="ok"?"Healthy":"Unknown";
  const diskClass=disk.status==="critical"?"r":disk.status==="warning"?"sm2":"g";
  const keep=h.retention_months?h.retention_months+" months":"Forever",sl=h.syslog;
  setHTML("#systemHealth",`<div class="kpi" title="Warning below 15% free; critical below 5% or 2 GB"><small>Disk</small><strong class="${diskClass}">${esc(diskLabel)}${disk.used_percent==null?"":" · "+esc(disk.used_percent)+"% used"}</strong><span class="d">${disk.free_bytes?esc(fmtBytes(disk.free_bytes))+" free of "+esc(fmtBytes(disk.total_bytes)):"Could not read disk capacity"}</span></div>
   <div class="kpi"><small>Database size</small><strong>${h.database_bytes==null?"Unavailable":esc(fmtBytes(h.database_bytes))}</strong><span class="d">${esc(h.database_engine||"Database")}${h.database_name?" · "+esc(h.database_name):""} (data + indexes)</span></div>
   <div class="kpi"><small>Backup storage</small><strong class="${h.backup_dir_exists?"g":"r"}">${h.backup_dir_exists?"Present":"Missing"}</strong><span class="d">Configured backup directory</span></div>
   <div class="kpi"><small>Logs kept for</small><strong>${esc(keep)}</strong><span class="d">${h.retention_months?"Older logs and backups are deleted daily":"Age-based cleanup is off"}</span></div>
   ${sl?`<div class="kpi"><small>Session Log receiver</small><strong class="${sl.running?"g":"r"}">${sl.running?"Running":sl.seen?"Not running":"Not set up"}</strong><span class="d">${sl.heartbeat?"Last report "+esc(fmtBdDateTime(sl.heartbeat)):"Receives device syslog"}</span></div>`:""}`);
  /* charts animate in on the first draw only; later 30-second refreshes update quietly (see app.css "Motion") */
  if(!renderDashboard.drawn){renderDashboard.drawn=true;setTimeout(()=>$("#dashboard")?.classList.add("charts-ready"),1600)}
}
