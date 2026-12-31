/* Compare recent IP assignments across devices. */
const loadIpDuplicates=(()=>{
  const root=$("#snmpDuplicates");
  const refresh=$("#sdRefresh"), results=$("#sdResults");
  const filters=root.querySelectorAll("[data-sd-tier]");
  const coverageDetails=$("#sdCoverageDetails"),coverageRows=$("#sdCoverageRows"),coverageSummary=$("#sdCoverage");
  let coverageSeq=0,coverageSize=10,coverageMode="missing";
  const coverageTrigger=()=>coverageSummary.querySelector(`[data-coverage-mode="${coverageMode}"]`);
  let autoRequested=false, autoTimer=null, lastProgress=-1, retryDelay=5000;
  const autoStatus=$("#sdRefreshStatus");
  const labels={all:"All",other:"Review",ignored:"Ignored"};
  const scope=$("#sdScope"), subnetField=$("#sdSubnet"), resetScope=scope.querySelector('[type="reset"]');
  let subnet="", displayed=null;
  const error=$("#sdLoadError");
  const statuses={up:"Up",down:"Down","admin-down":"Admin Down",unknown:"Unknown",backup:"Backup Only",stale:"Stale"};
  const stamp=new Intl.DateTimeFormat("en-GB",{timeZone:"Asia/Dhaka",day:"numeric",month:"short",year:"numeric",hour:"2-digit",minute:"2-digit"});
  // The dashboard can still open a High Risk report directly.
  const initialTier=new URLSearchParams(location.search).get("tier");
  let tier=["risk","other","ignored"].includes(initialTier)?initialTier:"all";
  let seq=0, listPage=1, size=10;
  filters.forEach(b=>b.setAttribute("aria-pressed",String(b.dataset.sdTier===tier)));
  function member(m){
    return `<li class="sd-row">
      <div><a class="sd-link" href="/devices/${m.device_id}">${esc(m.device)}</a><small>${esc(m.device_ip)}</small></div>
      <div class="m">${esc(m.interface)}</div>
      <div>${esc(m.description||"—")}</div>
      <div class="sd-state"><b class="sd-badge ${m.state==="admin-down"?"admin":esc(m.state)}">${statuses[m.state]||"Unknown"}</b>
        ${m.address_status==="duplicate"?'<small>Duplicate address</small>':""}
        ${m.port_state?`<small>Port ${statuses[m.port_state]||"Unknown"} · SNMP ${stamp.format(new Date(m.port_polled_at))} BDT</small>`:""}
        ${m.polled_at?`<small>${stamp.format(new Date(m.polled_at))} BDT</small>`:""}
        ${m.backup_at?`<small>Backup · ${stamp.format(new Date(m.backup_at))} BDT</small>`:""}</div>
    </li>`;
  }
  function groupAddress(g){
    const context=g.context?.trim();
    return `<b class="m">${esc(g.address)}</b>${context?`<span>Context · ${esc(context)}</span>`:""}`;
  }
  function ignoredGroup(g,index){
    const when=stamp.format(new Date(g.ignored_at))+" BDT";
    return `<section class="sd-group">
      <header>${groupAddress(g)}<strong>Ignored since ${esc(when)}</strong>
        <button class="b" type="button" data-sd-action="${index}">Restore</button></header>
      <ul>${g.members.map(m=>`<li class="sd-row"><div>${esc(m.device)}<small>${esc(m.device_ip)}</small></div><div class="m">${esc(m.interface)}</div></li>`).join("")}</ul>
    </section>`;
  }
  function section(g,index){
    const pair=!g.confirmed&&!g.scope&&new Set(g.members.map(m=>m.device_id)).size===2;
    const totals={};
    for(const m of g.members)totals[m.state]=(totals[m.state]||0)+1;
    const up=g.up===2&&g.count===2?"Both ports Up":g.count>g.members.length?`${g.up} of ${g.count} Up`:
      Object.keys(statuses).filter(k=>totals[k]).map(k=>totals[k]+" "+statuses[k]).join(" · ");
    const risk=g.confirmed>0?"High Risk · device reports duplicate":g.up_agents>=2?"High Risk · "+up:"Review · "+up;
    return `<section class="sd-group${g.confirmed>0?" sd-priority":g.up_agents>=2?" sd-high-risk":""}">
      <header>${groupAddress(g)}<strong>${risk}</strong>
        ${pair?`<button class="b" type="button" data-sd-action="${index}">Ignore pair</button>`:""}</header>
      ${g.reason?`<p class="sd-reason">${esc(g.reason)}</p>`:""}
      <ul>${g.members.map(member).join("")}</ul>
    </section>`;
  }
  let deferredRefresh;
  function refreshAfterInteraction(){
    clearTimeout(deferredRefresh);
    if(root.hidden)return;
    if(refresh.disabled ||
       (CSS.supports("selector(select:open)") && results.querySelector("select:open"))){
      deferredRefresh=setTimeout(refreshAfterInteraction,1000);
      return;
    }
    load(listPage);
  }
  async function checkAutoRefresh(start=false){
    clearTimeout(autoTimer);
    try {
      const r=await api("/api/snmp/ip-refresh",start?J("POST",{}):undefined);
      retryDelay=5000;
      const active=["queued","running"].includes(r.status);
      autoStatus.hidden=!active;
      if(active)autoStatus.textContent="Refreshing missing readings in background · "+r.attempted+" polled";
      // A retried POST can return the completed job during its cooldown.
      if(r.status==="complete"||(!start&&r.attempted!==lastProgress)){
        refreshAfterInteraction();
      }
      lastProgress=r.attempted;
      if(active)autoTimer=setTimeout(()=>checkAutoRefresh(),20000);

    }catch(e){
      if(e.status>=400 && e.status<500 && ![408,429].includes(e.status)){
        autoStatus.hidden=true;
        return;
      }
      autoStatus.hidden=false;
      autoStatus.textContent="Refresh status unavailable. Retrying…";
      // A failed status GET never queues a second refresh.
      autoTimer=setTimeout(()=>checkAutoRefresh(start),retryDelay);
      retryDelay=Math.min(60000,retryDelay*2);
    }
  }
  async function loadPending(container,page=1){
    const id=seq;
    const params=new URLSearchParams({tier:"pending",page,size:10});
    if(subnet)params.set("subnet",subnet);
    container.inert=true;
    try{
      const r=await api("/api/snmp/duplicate-ips?"+params);
      if(id!==seq||!container.isConnected)return;
      if(!r.total){container.remove();return}
      container.innerHTML=`<p class="sd-reason"><b>Verification pending · ${Number(r.total).toLocaleString()}</b> Missing or incomplete IP readings. Last known duplicates are excluded from live counts and alerts.</p>`+
        r.groups.map(g=>`<section class="sd-group">
          <header>${groupAddress(g)}<strong>Last seen ${stamp.format(new Date(g.last_seen))} BDT</strong></header>
          <ul>${g.members.map(m=>`<li class="sd-row"><div>${esc(m.device)}<small>${esc(m.device_ip)}</small></div><div class="m">${esc(m.interface)}</div></li>`).join("")}</ul>
        </section>`).join("")+
        (r.pages>1?`<button type="button" class="b" data-pending-page="${r.page-1}" ${r.page===1?"disabled":""}>Previous</button>
          Page ${r.page} of ${r.pages}
          <button type="button" class="b" data-pending-page="${r.page+1}" ${r.page===r.pages?"disabled":""}>Next</button>`:"");
    }catch(e){
      if(id===seq)container.innerHTML='<p class="sd-reason">Could not check last known duplicates. Use Refresh to retry.</p>';
    }finally{container.inert=false}
  }
  function render(r){
    const c=r.coverage;
    const highRisk=r.priority+(r.confirmed_total||0);
    const ignored=tier==="ignored";
    const total=tier==="risk"?highRisk:r.total;
    const summary=ignored?r.total+" ignored pairs":
      (tier==="risk"?"High Risk · ":"")+total+" "+(total===1?"duplicate IP":"duplicate IPs");
    $("#sdSummary").textContent=summary+(subnet?" · "+subnet:"");
    const missing=Math.max(0,c.total-c.devices);
    coverageSummary.textContent=`${c.devices} of ${c.total} devices with IP readings · ${c.addresses} addresses · Last ${r.minutes} min`+
      ` · ${c.indexed||0} indexed backups`+
      (c.analysis_at?` · Last analysis ${stamp.format(new Date(c.analysis_at))} BDT`:"");
    if(missing&&!autoRequested){autoRequested=true;checkAutoRefresh(true)}
    function addCoverageButton(label,mode){
      const button=document.createElement("button");
      button.type="button";
      button.className="b sd-coverage-btn";
      button.textContent=label;
      button.dataset.coverageMode=mode;
      button.setAttribute("aria-expanded",String(coverageDetails.open&&coverageMode===mode));
      button.setAttribute("aria-haspopup","dialog");
      button.setAttribute("aria-controls","sdCoverageDetails");
      button.addEventListener("click",()=>{coverageMode=mode;openCoverage(1)});
      coverageSummary.append(" ",button);
    }
    if(missing)addCoverageButton(`Missing ${missing}`,"missing");
    if(c.legacy)addCoverageButton(`${c.legacy} legacy IPv4`,"legacy");
    if(c.full!=null)addCoverageButton(`Coverage · ${c.full} full · ${c.partial} partial`,"all");
    if(coverageDetails.open&&!coverageTrigger())closeCoverage();
    const counts=ignored?{ignored:r.total}:{all:r.total,risk:highRisk,other:r.total-highRisk};
    filters.forEach(b=>{const key=b.dataset.sdTier;b.textContent=labels[key]+(counts[key]==null?"":"  "+counts[key]);b.setAttribute("aria-pressed",String(tier===key))});
    const empty=ignored?"No saved entries match this filter.":r.changed?"Readings changed. Refresh the report.":!c.devices&&!c.indexed?
      "No recent IP readings. Check device polling and address availability.":
      tier!=="all"?"No groups match this filter.":"No duplicate IPs in the available readings.";
    const pager=r.groups.length?pagerBar("snmpDuplicates",{page:r.page,pages:r.pages,total:r.filtered??counts[tier],size})
      .replace('aria-label="Rows per page"','id="sdPageSize" aria-label="Duplicate IP rows per page" title="Number of duplicate IP groups per page"'):"";
    if(ignored){
      results.innerHTML=r.groups.length?r.groups.map(ignoredGroup).join("")+pager:`<p class="sd-empty">${empty}</p>`;
      return;
    }
    results.innerHTML=(r.groups.length?`<div class="sd-row sd-columns"><span>Router</span><span>Port</span><span>Description</span><span>Port state</span></div>${r.groups.map(section).join("")}${pager}`:
      `<p class="sd-empty">${empty}</p>`);
    if(tier==="all"&&c.pending_possible){
      const pending=document.createElement("div");
      pending.id="sdPending";
      pending.setAttribute("aria-live","polite");
      results.prepend(pending);
      loadPending(pending);
    }
  }
  async function load(page=1,focus=false){
    if(root.hidden){refresh.disabled=false;results.inert=false;results.removeAttribute("aria-busy");return}
    const id=++seq;
    const params=new URLSearchParams({tier,page,size});
    if(subnet)params.set("subnet",subnet);
    refresh.disabled=true;
    results.inert=true;
    results.setAttribute("aria-busy","true");
    if(!displayed||tier!==displayed.tier||subnet!==displayed.subnet){
      displayed=null;
      listPage=1;
      error.hidden=true;
      results.replaceChildren();
      $("#sdSummary").textContent="Checking duplicate IPs…";
      filters.forEach(b=>{
        b.textContent=labels[b.dataset.sdTier];
        b.setAttribute("aria-pressed",String(tier===b.dataset.sdTier));
      });
    }
    try{
      const r=await api("/api/snmp/duplicate-ips?"+params);
      if(id!==seq)return;
      listPage=r.page;
      size=r.size||size;
      render(r);
      results.inert=false;
      const sameList=displayed && tier===displayed.tier && subnet===displayed.subnet;
      const revision=sameList && listPage>1 ? displayed.revision : r.revision;
      displayed={tier,subnet,size,revision,groups:r.groups};
      error.hidden=!revision || revision===r.revision;
      if(!error.hidden)error.textContent="Duplicate IPs changed while paging. Click Refresh to review from page 1.";
      if(focus){results.focus({preventScroll:true});pagerTop("snmpDuplicates")}
    }catch(e){
      if(id!==seq)return;
      if(displayed&&tier===displayed.tier&&subnet===displayed.subnet){
        size=displayed.size;
        const control=results.querySelector("#sdPageSize");
        if(control)control.value=String(size);
        error.textContent="Refresh failed. Showing the previous report. "+e.message;
        error.hidden=false;
        return;
      }
      displayed=null;
      error.hidden=true;
      $("#sdSummary").textContent="Readings unavailable";
      $("#sdCoverage").textContent="";closeCoverage();
      filters.forEach(b=>{
        b.textContent=labels[b.dataset.sdTier];
        b.setAttribute("aria-pressed",String(tier===b.dataset.sdTier));
      });
      results.innerHTML=errorState("Could not load duplicate IPs",e);
    }finally{
      if(id===seq){refresh.disabled=false;results.inert=false;results.removeAttribute("aria-busy")}
    }
  }
  function closeCoverage(){
    if(coverageDetails.open)coverageDetails.close();
    else {coverageSeq++;coverageRows.innerHTML="";}
  }
  coverageDetails.addEventListener("close",()=>{
    coverageSeq++;coverageRows.innerHTML="";
    const trigger=coverageTrigger();
    trigger?.setAttribute("aria-expanded","false");
    trigger?.focus();
  });
  async function openCoverage(page){
    const id=++coverageSeq;
    $("#sdCoverageTitle").textContent={all:"IP coverage",legacy:"Legacy IPv4",missing:"Missing devices"}[coverageMode];
    $("#sdCoverageIntro").textContent=coverageMode==="missing"?"Devices without current IP address readings":
      "Full means both address families returned usable readings without gaps detected. Missing addresses may still be in use.";
    if(!coverageDetails.open)coverageDetails.showModal();
    coverageTrigger()?.setAttribute("aria-expanded","true");
    coverageRows.innerHTML='<div class="loading-block" role="status">Checking coverage…</div>';
    try{
      const r=await api("/api/snmp/ip-coverage?"+new URLSearchParams({page,size:coverageSize,scope:coverageMode}));
      if(id!==coverageSeq)return;
      const reasonLabels={
        "No SNMP poll recorded":"No poll recorded","SNMP polling disabled":"Polling disabled",
        "Not polled yet":"Not polled yet","Device changed since last poll":"Reading invalidated",
        "Latest SNMP poll unsuccessful":"Poll unsuccessful","IP reading outside freshness window":"Stale reading",
        "SNMP poll OK; no current eligible IP-MIB addresses":"No IP data"
      };
      const statuses={full:"Full",partial:"Partial",empty:"No rows returned",unknown:"Unknown",
        unsupported:"Unsupported in SNMP view",timeout:"Timeout"};
      const rows=r.rows.map(m=>{
        const family=(name,key,legacy)=>name+" · "+(statuses[m[key]]||"Unknown")+(legacy?" (legacy)":"");
        const detail=m.ipv4?`<small>${esc(family("IPv4","ipv4",m.legacy4))}</small><small>${esc(family("IPv6","ipv6",m.legacy6))}</small>`:"";
        return `<tr><td data-coverage-label="Device"><a class="sd-link" href="/devices/${m.id}">${esc(m.name)}</a><small class="m sd-device-ip">${esc(m.ip)}</small></td>
          <td data-coverage-label="Last poll">${m.last_poll_at?stamp.format(new Date(m.last_poll_at))+" BDT":"Never"}</td>
          <td data-coverage-label="Coverage"><span class="sd-coverage-reason">${esc(reasonLabels[m.reason]||m.reason)}</span>
          ${m.has_reading?"":`<small class="sd-reason-detail">${esc(m.reason)}</small>`}${detail}</td></tr>`;
      }).join("");
      coverageRows.innerHTML=`<div class="sd-coverage-overview"><div><b>${r.missing} missing</b><span>${Math.max(0,r.total-r.missing)} of ${r.total} devices with readings · Last ${r.minutes} min</span></div><button type="button" class="b" data-coverage-refresh>Refresh</button></div>`+
        (rows?`<div class="sd-coverage-table"><table aria-label="IP address coverage"><thead><tr><th>Device / management IP</th><th>Last poll</th><th>Coverage</th></tr></thead><tbody>${rows}</tbody></table></div>`:'<p class="sd-empty">No devices match this filter.</p>')+
        pagerBar("snmpCoverage",{page:r.page,pages:r.pages,total:r.filtered??r.missing,size:r.size||coverageSize})
          .replaceAll("data-pg=","data-coverage-page=")
          .replace('aria-label="Rows per page"','id="sdCoverageSize" aria-label="Coverage rows per page"');
    }catch(e){if(id===coverageSeq)coverageRows.innerHTML=errorState("Could not check missing IP readings",e)}
  }
  $("#sdCoverageClose").addEventListener("click",closeCoverage);
  coverageRows.addEventListener("click",e=>{const refresh=e.target.closest("[data-coverage-refresh]");if(refresh){openCoverage(1);return}const b=e.target.closest("[data-coverage-page]");if(b&&!b.disabled)openCoverage(Number(b.dataset.coveragePage))});
  coverageRows.addEventListener("change",e=>{if(e.target.id==="sdCoverageSize"){coverageSize=Number(e.target.value);openCoverage(1)}});
  scope.onsubmit=e=>{
    e.preventDefault();
    subnet=subnetField.value.trim();
    resetScope.hidden=!subnet;
    load();
  };
  scope.onreset=()=>{subnet="";resetScope.hidden=true;load()};
  refresh.onclick=()=>load();
  results.addEventListener("change",e=>{
    if(e.target.id!=="sdPageSize"||refresh.disabled||!displayed)return;
    const first=(listPage-1)*displayed.size;
    size=Number(e.target.value);
    load(Math.floor(first/size)+1,true);
  });
  filters.forEach(b=>b.onclick=()=>{
    if(refresh.disabled||(displayed&&tier===b.dataset.sdTier))return;
    tier=b.dataset.sdTier;
    const url=new URL(location.href);
    if(tier==="all")url.searchParams.delete("tier");
    else url.searchParams.set("tier",tier);
    history.replaceState(history.state,"",url);
    load();
  });
  results.addEventListener("click",async e=>{
    const b=e.target.closest("button");
    if(!b||b.disabled||refresh.disabled||!displayed)return;
    if(b.dataset.pendingPage)loadPending(b.closest("#sdPending"),Number(b.dataset.pendingPage));
    if(b.dataset.pg)load(Number(b.dataset.pg),true);
    if(!b.hasAttribute("data-sd-action"))return;
    const g=displayed.groups[Number(b.dataset.sdAction)], restore=Boolean(g.ignore_id);
    const pair=new Map(g.members.map(m=>[m.device_id,m.device+" ("+m.device_ip+")"]));
    const payload=restore?{action:"restore",id:g.ignore_id}:{
      action:"ignore",devices:[...pair.keys()],address:g.address,context:g.context,tier:"all"
    };
    const ok=await confirmAction({
      title:restore?"Restore duplicate detection?":"Ignore this router pair?",
      message:restore?"This rule will be removed for everyone. Matching conflicts will appear again.":
        "Hide this IP for these two routers in this context for everyone, including alerts. A third router or a device-reported duplicate will still appear.",
      detail:[g.address,g.context?.trim(),...pair.values()].filter(Boolean).join(" · "),
      confirm:restore?"Restore":"Ignore pair",danger:false,warn:!restore,
      run:()=>api("/api/snmp/duplicate-ips",J("POST",payload))
    });
    if(ok){toast(restore?"Duplicate detection restored.":"Pair ignored. You can restore it from Ignored.");load(listPage,true)}
  });
  return async ()=>{
    await load();
    if(location.hash==="#snmpDuplicates")root.scrollIntoView({block:"start"});
  };
})();
