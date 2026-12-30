/* Compare recent IP assignments across devices. */
const loadIpDuplicates=(()=>{
  const root=$("#snmpDuplicates");
  const refresh=$("#sdRefresh"), results=$("#sdResults");
  const filters=root.querySelectorAll("[data-sd-tier]");
  const coverageDetails=$("#sdCoverageDetails"),coverageRows=$("#sdCoverageRows"),coverageSummary=$("#sdCoverage");
  let coverageSeq=0,coverageSize=10;
  let autoRequested=false, autoTimer=null, lastProgress=-1;
  const autoStatus=$("#sdRefreshStatus");
  const labels={all:"All",risk:"High Risk",other:"Review"};
  const statuses={up:"Up",down:"Down","admin-down":"Admin Down",unknown:"Unknown",backup:"Backup Only",stale:"Stale"};
  const stamp=new Intl.DateTimeFormat("en-GB",{timeZone:"Asia/Dhaka",day:"numeric",month:"short",year:"numeric",hour:"2-digit",minute:"2-digit"});
  let tier="all", seq=0, listPage=1, size=10;
  function member(m){
    return `<li class="sd-row">
      <div><a class="sd-link" href="/devices/${m.device_id}">${esc(m.device)}</a><small>${esc(m.device_ip)}</small></div>
      <div class="m">${esc(m.interface)}</div>
      <div>${esc(m.description||"—")}</div>
      <div class="sd-state"><b class="sd-badge ${m.state==="admin-down"?"admin":esc(m.state)}">${statuses[m.state]||"Unknown"}</b>
        ${m.address_status==="duplicate"?'<small>Duplicate address</small>':""}
        ${m.port_state?`<small>Port ${statuses[m.port_state]||"Unknown"} · SNMP ${stamp.format(new Date(m.port_polled_at))} BDT</small>`:""}
        ${m.polled_at?`<small>SNMP · ${stamp.format(new Date(m.polled_at))} BDT</small>`:""}
        ${m.backup_at?`<small>Backup · ${stamp.format(new Date(m.backup_at))} BDT</small>`:""}</div>
    </li>`;
  }
  function section(g){
    const totals={};
    for(const m of g.members)totals[m.state]=(totals[m.state]||0)+1;
    const up=g.up===2&&g.count===2?"Both ports Up":g.count>g.members.length?`${g.up} of ${g.count} Up`:
      Object.keys(statuses).filter(k=>totals[k]).map(k=>totals[k]+" "+statuses[k]).join(" · ");
    const risk=g.confirmed>0?"High Risk · device reports duplicate":g.up_agents>=2?"High Risk · "+up:"Review · "+up;
    return `<section class="sd-group${g.confirmed>0?" sd-priority":g.up_agents>=2?" sd-high-risk":""}">
      <header><b class="m">${esc(g.address)}</b><span>Context · ${esc(g.context||"Default / unspecified")}</span><strong>${risk}</strong></header>
      ${g.reason?`<p class="sd-reason">${esc(g.reason)}</p>`:""}
      <ul>${g.members.map(member).join("")}</ul>
    </section>`;
  }
  async function checkAutoRefresh(start=false){
    clearTimeout(autoTimer);
    try {
      const r=await api("/api/snmp/ip-refresh",start?J("POST",{}):undefined);
      const active=["queued","running"].includes(r.status);
      autoStatus.hidden=!active;
      if(active)autoStatus.textContent="Refreshing missing readings in background · "+r.attempted+" polled";
      if(!start && (r.attempted!==lastProgress||r.status==="complete") && !root.hidden &&
          !results.hasAttribute("aria-busy"))load(listPage);
      lastProgress=r.attempted;
      if(active)autoTimer=setTimeout(()=>checkAutoRefresh(),20000);

    }catch(_){autoStatus.hidden=true}
  }
  function render(r){
    const c=r.coverage;
    const highRisk=r.priority+(r.confirmed_total||0);
    $("#sdSummary").textContent=r.total+" "+(r.total===1?"duplicate IP":"duplicate IPs");
    const missing=Math.max(0,c.total-c.devices);
    coverageSummary.textContent=`${c.devices} of ${c.total} devices with IP readings · ${c.addresses} addresses · Last ${r.minutes} min`+
      (c.legacy?` · ${c.legacy} legacy IPv4`:"")+` · ${c.indexed||0} indexed backups`+
      (c.analysis_at?` · Last analysis ${stamp.format(new Date(c.analysis_at))} BDT`:"");
    if(missing&&!autoRequested){autoRequested=true;checkAutoRefresh(true)}
    if(missing){const button=document.createElement("button");button.type="button";button.className="b sd-coverage-btn";button.textContent=`Missing ${missing}`;button.setAttribute("aria-expanded",String(coverageDetails.open));button.setAttribute("aria-haspopup","dialog");button.setAttribute("aria-controls","sdCoverageDetails");button.addEventListener("click",()=>openCoverage(1));coverageSummary.append(" ",button)}
    else closeCoverage();
    const counts={all:r.total,risk:highRisk,other:r.total-highRisk};
    filters.forEach(b=>{const key=b.dataset.sdTier;b.textContent=labels[key]+"  "+counts[key];b.setAttribute("aria-pressed",String(tier===key))});
    const empty=r.changed?"Readings changed. Refresh the report.":!c.devices&&!c.indexed?
      "No recent IP readings. Check device polling and address availability.":
      tier!=="all"?"No groups match this filter.":"No duplicate IPs in the available readings.";
    const pager=r.groups.length?pagerBar("snmpDuplicates",{page:r.page,pages:r.pages,total:counts[tier],size})
      .replace('aria-label="Rows per page"','id="sdPageSize" aria-label="Duplicate IP rows per page" title="Number of duplicate IP groups per page"'):"";
    results.innerHTML=(r.groups.length?`<div class="sd-row sd-columns"><span>Router</span><span>Port</span><span>Description</span><span>Port state</span></div>${r.groups.map(section).join("")}${pager}`:
      `<p class="sd-empty">${empty}</p>`);
  }
  async function load(page=1,focus=false){
    if(root.hidden){refresh.disabled=false;results.removeAttribute("aria-busy");return}
    const id=++seq;
    const params=new URLSearchParams({tier,page,size});
    refresh.disabled=true;
    results.setAttribute("aria-busy","true");
    try{
      const r=await api("/api/snmp/duplicate-ips?"+params);
      if(id!==seq)return;
      listPage=r.page;
      render(r);
      if(focus)results.focus();
    }catch(e){
      if(id!==seq)return;
      $("#sdSummary").textContent="Readings unavailable";
      $("#sdCoverage").textContent="";closeCoverage();
      filters.forEach(b=>{b.textContent=labels[b.dataset.sdTier]});
      results.innerHTML=errorState("Could not load duplicate IPs",e);
    }finally{
      if(id===seq){refresh.disabled=false;results.removeAttribute("aria-busy")}
    }
  }
  function closeCoverage(){
    if(coverageDetails.open)coverageDetails.close();
    else {coverageSeq++;coverageRows.innerHTML="";}
  }
  coverageDetails.addEventListener("close",()=>{
    coverageSeq++;coverageRows.innerHTML="";
    const trigger=coverageSummary.querySelector(".sd-coverage-btn");
    trigger?.setAttribute("aria-expanded","false");
    trigger?.focus();
  });
  async function openCoverage(page){
    const id=++coverageSeq;
    if(!coverageDetails.open)coverageDetails.showModal();
    coverageSummary.querySelector(".sd-coverage-btn")?.setAttribute("aria-expanded","true");
    coverageRows.innerHTML='<div class="loading-block" role="status">Checking coverage…</div>';
    try{
      const r=await api("/api/snmp/ip-coverage?"+new URLSearchParams({page,size:coverageSize}));
      if(id!==coverageSeq)return;
      const reasonLabels={
        "No SNMP poll recorded":"No poll recorded","SNMP polling disabled":"Polling disabled",
        "Not polled yet":"Not polled yet","Device changed since last poll":"Reading invalidated",
        "Latest SNMP poll unsuccessful":"Poll unsuccessful","IP reading outside freshness window":"Stale reading",
        "SNMP poll OK; no current eligible IP-MIB addresses":"No IP data"
      };
      const rows=r.rows.map(m=>`<tr><td data-coverage-label="Device"><a class="sd-link" href="/devices/${m.id}">${esc(m.name)}</a><small class="m sd-device-ip">${esc(m.ip)}</small></td><td data-coverage-label="Last poll">${m.last_poll_at?stamp.format(new Date(m.last_poll_at))+" BDT":"Never"}</td><td data-coverage-label="Reason"><span class="sd-coverage-reason">${esc(reasonLabels[m.reason]||"Review")}</span><small class="sd-reason-detail">${esc(m.reason)}</small></td></tr>`).join("");
      coverageRows.innerHTML=`<div class="sd-coverage-overview"><div><b>${r.missing} missing</b><span>${Math.max(0,r.total-r.missing)} of ${r.total} devices covered · Last ${r.minutes} min</span></div><button type="button" class="b" data-coverage-refresh>Refresh</button></div>`+
        (rows?`<div class="sd-coverage-table"><table aria-label="Missing IP readings"><thead><tr><th>Device / management IP</th><th>Last poll</th><th>Reason</th></tr></thead><tbody>${rows}</tbody></table></div>`:'<p class="sd-empty">All inventory devices have current IP readings.</p>')+
        pagerBar("snmpCoverage",{page:r.page,pages:r.pages,total:r.missing,size:r.size||coverageSize})
          .replaceAll("data-pg=","data-coverage-page=")
          .replace('aria-label="Rows per page"','id="sdCoverageSize" aria-label="Missing devices rows per page"');
    }catch(e){if(id===coverageSeq)coverageRows.innerHTML=errorState("Could not check missing IP readings",e)}
  }
  $("#sdCoverageClose").addEventListener("click",closeCoverage);
  coverageRows.addEventListener("click",e=>{const refresh=e.target.closest("[data-coverage-refresh]");if(refresh){openCoverage(1);return}const b=e.target.closest("[data-coverage-page]");if(b&&!b.disabled)openCoverage(Number(b.dataset.coveragePage))});
  coverageRows.addEventListener("change",e=>{if(e.target.id==="sdCoverageSize"){coverageSize=Number(e.target.value);openCoverage(1)}});
  refresh.onclick=()=>load();
  results.addEventListener("change",e=>{if(e.target.id==="sdPageSize"){size=Number(e.target.value);load(1,true)}});
  filters.forEach(b=>b.onclick=()=>{if(!refresh.disabled&&tier!==b.dataset.sdTier){tier=b.dataset.sdTier;load()}});
  results.addEventListener("click",e=>{
    const b=e.target.closest("button");
    if(!b||b.disabled)return;
    if(b.dataset.pg)load(Number(b.dataset.pg),true);
  });
  return load;
})();
