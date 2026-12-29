/* Compare saved inventory polls independently of the backup duplicate catalogue. */
(() => {
  const root=$("#snmpDuplicates");
  if(!root)return;
  const input=$("#sdFind"), refresh=$("#sdRefresh"), results=$("#sdResults");
  const filters=root.querySelectorAll("[data-sd-tier]");
  const labels={all:"All",up:"2+ Up",other:"Other"};
  const statuses={up:"Up",down:"Down","admin-down":"Admin Down",unknown:"Unknown"};
  const stamp=new Intl.DateTimeFormat("en-GB",{timeZone:"Asia/Dhaka",day:"numeric",month:"short",hour:"2-digit",minute:"2-digit"});
  let tier="all", seq=0, timer, group=null, listPage=1;
  function portDetails(m){
    const evidence={forwarding:"LACP collecting and distributing",synchronized:"LACP synchronized",unconfirmed:"LACP unconfirmed",unknown:"LACP unknown"};
    const confirmed=m.members.some(p=>p.lacp==="forwarding"||p.lacp==="synchronized");
    const label=(confirmed?"LACP":"LAG")+(m.aggregate!==m.interface?" "+m.aggregate:"");
    const suffix=m.aggregate?` <span>${esc(label)} · ${m.member_count?m.member_count+" attached":"Members unavailable"}</span>`:"";
    return `<details><summary><span class="m">${esc(m.interface)}</span>${suffix}</summary>
      <small>IP-MIB · ${esc(m.source)} · ifIndex ${m.if_index}</small>
      ${m.members.map(p=>`<small><b class="m">${esc(p.name)}</b> · ${statuses[p.state]} · ${evidence[p.lacp]} · ${esc(p.source)}</small>`).join("")}
      ${m.member_count>m.members.length?`<small>Showing the first ${m.members.length} members.</small>`:""}</details>`;
  }
  function member(m){
    return `<li class="sd-row">
      <div><a class="sd-link" href="/devices/${m.device_id}">${esc(m.device)}</a><small>${esc(m.device_ip)}</small></div>
      <div>${portDetails(m)}</div>
      <div>${esc(m.description||"—")}</div>
      <div class="sd-state"><b class="sd-badge ${m.state==="admin-down"?"admin":esc(m.state)}">${statuses[m.state]}</b>
        <small>${stamp.format(new Date(m.polled_at))} BDT</small></div>
    </li>`;
  }
  function section(g){
    const totals={};
    for(const m of g.members)totals[m.state]=(totals[m.state]||0)+1;
    const up=g.up===2&&g.count===2?"Both ports Up":g.count>g.members.length?`${g.up} of ${g.count} Up`:
      Object.keys(statuses).filter(k=>totals[k]).map(k=>totals[k]+" "+statuses[k]).join(" · ");
    return `<section class="sd-group${g.up>=2?" sd-priority":""}">
      <header><b class="m">${esc(g.address)}</b>${g.context?`<span>Context ${esc(g.context)}</span>`:""}<strong>${up}</strong></header>
      <ul>${g.members.map(member).join("")}</ul>
      ${!group&&g.count>g.members.length?`<button type="button" class="b" data-sd-group="${g.members[0].id}">All ${g.count} devices</button>`:""}
    </section>`;
  }
  function render(r){
    const c=r.coverage;
    $("#sdSummary").textContent=`${r.total} candidate ${r.total===1?"group":"groups"} · ${r.priority} with 2+ Up ports`;
    $("#sdCoverage").textContent=`${c.devices} of ${c.total} devices with usable IPs · ${c.addresses} addresses · Last ${r.minutes} min`+
      (c.legacy?` · ${c.legacy} IPv4 only`:"");
    const counts={all:r.total,up:r.priority,other:r.total-r.priority};
    filters.forEach(b=>{const key=b.dataset.sdTier;b.textContent=labels[key]+"  "+counts[key];b.setAttribute("aria-pressed",String(tier===key))});
    const empty=r.changed?"Readings changed. Refresh the report.":!c.devices?
      "No recent IP readings. Run Poll SNMP on devices or enable periodic inventory polling. The device must expose IP-MIB.":
      input.value||tier!=="all"?"No groups match this filter.":"No duplicate candidates in the available readings.";
    const pager=r.pages>1?`<div class="ip-search-pager"><span>Page ${r.page} of ${r.pages}</span><span class="sp"></span>
      <button type="button" class="b" data-sd-page="${r.page-1}" ${r.page<=1?"disabled":""}>Previous</button>
      <button type="button" class="b" data-sd-page="${r.page+1}" ${r.page>=r.pages?"disabled":""}>Next</button></div>`:"";
    results.innerHTML=(group?'<button type="button" class="b" data-sd-back>All candidates</button>':"")+
      (r.groups.length?`<div class="sd-row sd-columns"><span>Router</span><span>Port</span><span>Description</span><span>Port state</span></div>${r.groups.map(section).join("")}${pager}`:
      `<p class="sd-empty">${empty}</p>`);
  }
  async function load(page=1,detail=null,focus=false){
    clearTimeout(timer);
    if($("#ipSearchForm").hidden||$("#ipDuplicatePanel").hidden){refresh.disabled=false;results.removeAttribute("aria-busy");return}
    const id=++seq;
    const params=new URLSearchParams({tier,page,q:input.value.trim()});
    if(detail)params.set("group",detail);
    refresh.disabled=true;
    results.setAttribute("aria-busy","true");
    try{
      const r=await api("/api/snmp/duplicate-ips?"+params);
      if(id!==seq)return;
      group=detail;
      if(!group)listPage=r.page;
      render(r);
      if(focus)results.focus();
    }catch(e){
      if(id!==seq)return;
      $("#sdSummary").textContent="Readings unavailable";
      $("#sdCoverage").textContent="";
      filters.forEach(b=>{b.textContent=labels[b.dataset.sdTier]});
      results.innerHTML=errorState("Could not load SNMP candidates",e);
    }finally{
      if(id===seq){refresh.disabled=false;results.removeAttribute("aria-busy")}
    }
  }
  input.addEventListener("input",()=>{clearTimeout(timer);seq++;timer=setTimeout(()=>load(),300)});
  input.addEventListener("keydown",e=>{if(e.key==="Enter"){e.preventDefault();load()}});
  refresh.onclick=()=>load();
  filters.forEach(b=>b.onclick=()=>{tier=b.dataset.sdTier;load()});
  results.addEventListener("click",e=>{
    const b=e.target.closest("button");
    if(!b||b.disabled)return;
    if(b.hasAttribute("data-sd-back"))load(listPage,null,true);
    else if(b.dataset.sdGroup)load(1,b.dataset.sdGroup,true);
    else if(b.dataset.sdPage)load(Number(b.dataset.sdPage),group,true);
  });
  window.addEventListener("backup:view",e=>{if(e.detail==="ipSearchForm")load()});
  $("#ipSearchClear").addEventListener("click",()=>load());
  load();
})();
