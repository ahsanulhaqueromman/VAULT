/* VAULT - pages/backups.js
   Configuration Backups page (/backups), one device's own backup page (/devices/<id>), and the viewer / compare pop-up.
   Loaded by presentation/templates/base.html on every screen; all scripts share one global scope (see core/helpers.js). */

/* ---- backups tab: every saved version per device; view, compare (diff), download or delete ---- */
/* one row = one saved version; prev = the file before it (for "Compare with previous"), "" if none */
const bkAttr=(a,d,f)=>`data-a="${a}" data-d="${esc(d)}" data-f="${esc(f)}"`;
const FOLDER_IC='<svg class="bk-ic" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/></svg>';
function backupActions(d,f,prev){
  return `<button class="link" ${bkAttr("view",d,f.file)}>View</button>
    <a class="link op" href="/api/backups/${encodeURIComponent(d)}/${f.file.split("/").map(encodeURIComponent).join("/")}?download=1">Download</a>
    ${prev?`<button class="link op" ${bkAttr("diff",d,f.file)} data-p="${esc(prev)}">Compare with previous</button>`:""}`;
}
function bkRow(d,f,prev,latest){
  return `<div class="row"><span class="n">${esc(f.name||f.file)}${latest?' <span class="tag">Latest</span>':""}</span><span class="t">${esc(fmtBdDateTime(f.time))} &middot; ${(f.size/1024).toFixed(1)} KB</span>
    <span>${backupActions(d,f,prev)}
    <button class="link d adm" ${bkAttr("del",d,f.file)}>Delete</button></span></div>`;
}
/* Backups tab: every device shows only its latest backup; older versions load when asked */
let bkData=[],selBk=new Set(),targetBackupDevice=null;
/* bkFocus = folder name of the ONE device opened from the Devices list (null = show every device) */
let bkFocus=null;
const bkVisible=()=>{const q=($("#bkSearch")?.value||"").trim().toLocaleLowerCase();
  return bkData.filter(d=>(!bkFocus||(d.count&&d.name===bkFocus))&&(!q||String(d.name||"").toLocaleLowerCase().includes(q)||String(d.device_ip||"").toLocaleLowerCase().includes(q)||String(d.latest?.time||"").toLocaleLowerCase().includes(q)))};
async function loadBackups(){
  try{
    bkData=await api("/api/backups");
    [...selBk].forEach(n=>{if(!bkData.some(d=>d.name===n&&d.count>0))selBk.delete(n)});
    renderBackups();
  }catch(err){
    $("#bkList").innerHTML=errorState("Could not load the backups",err);
  }
}
async function renderDeviceTree(tree, box){
  box.innerHTML='<div class="row">Loading dated folders…</div>';
  try{
    if(!tree.years.length){box.innerHTML='<div class="row"><span class="t">No dated folders yet. The first backup creates a folder.</span></div>';return}
    // Year > short Month > Day hierarchy.
    const monthNames=["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"];
    const normalizedYears=tree.years.map(y=>{
      const groups=new Map();
      (y.months||[]).forEach(m=>{
        const mnum=Number(m.month_number)||monthNames.indexOf(String(m.month))+1;
        if(!mnum||mnum<1||mnum>12)return;
        if(!groups.has(mnum))groups.set(mnum,{month:monthNames[mnum-1],month_number:mnum,days:[]});
        (m.days||[]).forEach(d=>groups.get(mnum).days.push(d));
      });
      (y.days||[]).forEach(d=>{
        const date=String(d.date||""); const match=date.match(/^(\d{4})-(\d{2})-(\d{2})$/);
        const mnum=match?Number(match[2]):0;
        if(mnum>=1&&mnum<=12){if(!groups.has(mnum))groups.set(mnum,{month:monthNames[mnum-1],month_number:mnum,days:[]});groups.get(mnum).days.push(d)}
      });
      return {...y,months:[...groups.values()].sort((a,b)=>b.month_number-a.month_number).map(m=>({...m,days:m.days.sort((a,b)=>String(b.date||`${y.year}-${String(m.month_number).padStart(2,"0")}-${a.day}`).localeCompare(String(a.date||`${y.year}-${String(m.month_number).padStart(2,"0")}-${b.day}`)))}))};
    });
    // The Latest marker must follow the newest SAVED configuration file, not the
    // most recent check date. An unchanged run may create a day folder/run.json
    // without creating a new configuration snapshot.
    // Use the same ordering as retention and downloads, including same-second snapshots.
    const latestFilePath=tree.latest_file??normalizedYears.flatMap(y=>y.months)
      .flatMap(m=>m.days).find(d=>d.files?.length)?.files[0].file??"";
    box.innerHTML=normalizedYears.map(y=>`<details class="tree-year"><summary>${FOLDER_IC}${esc(y.year)}</summary>`+
      (y.months||[]).map(m=>`<details class="tree-month"><summary>${FOLDER_IC}${esc(m.month)}</summary>`+
        (m.days||[]).map(d=>{
          const meta=d.metadata||{},files=d.files||[],fullDate=d.date||`${y.year}-${String(m.month_number).padStart(2,"0")}-${d.day}`;
          const sortedFiles=files.slice().sort((a,b)=>String(b.time||b.name).localeCompare(String(a.time||a.name)));
          const isLatest=sortedFiles.some(f=>String(f.file||"")===latestFilePath);
          // Do not show an old configuration-change timestamp under an unchanged date folder.
          const runStatus = String(meta.status || "").toUpperCase();
          const noChange = runStatus === "UNCHANGED" || files.length === 0;
          const changeDate = String(meta.last_change_date || "").slice(0, 10);
          const changedOnThisDay = !noChange && files.length > 0 && changeDate === fullDate;
          const changeLabel = noChange
            ? '<span class="tag nochg">No change</span>'
            : (changedOnThisDay
                ? `<span class="t">Configuration changed: ${esc(meta.last_change_date)}</span>`
                : '<span class="t">Configuration saved on this date</span>');
          return `<div class="tree-day"><div class="tree-day-title">${FOLDER_IC}${esc(d.day)} ${isLatest?'<span class="tag latest-tag">Latest</span>':""}${changeLabel}</div>`+
            (sortedFiles.length?sortedFiles.map(f=>`<div class="row tree-file${String(f.file||"")===latestFilePath?' latest-jump-target':""}"${String(f.file||"")===latestFilePath?' data-latest-file="1"':""}><span class="n">${esc(f.name)}${String(f.file||"")===latestFilePath?' <span class="tag latest-tag">Latest</span>':""}</span><span class="t">${(f.size/1024).toFixed(1)} KB · ${esc(fmtBdDateTime(f.time))}</span><span><button class="link" ${bkAttr("view",tree.device,f.file)}>View</button><a class="link op" data-seen="${esc(f.file)}" href="/api/backups/${encodeURIComponent(tree.device)}/${f.file.split("/").map(encodeURIComponent).join("/")}?download=1">Download</a><button class="link d adm" ${bkAttr("del",tree.device,f.file)}>Delete</button></span></div>`).join(""):`<div class="row tree-file"><span class="t">Configuration checked. No changes found. ${meta.last_change_file ? `Last saved: ${esc(meta.last_change_file)}` : 'No configuration has been saved yet.'}</span></div>`)+`</div>`;
        }).join("")+`</details>`).join("")+`</details>`).join("");
  }catch(err){box.innerHTML=errorState("Could not load the backup folders",err)}
}

function renderBackups(){
  if(bkFocus&&!bkData.some(d=>d.name===bkFocus))bkFocus=null;      /* folder vanished (deleted) -> back to the full list */
  const filtered=bkVisible();
  const {rows:g,bar}=paginate("backups",filtered);
  const focusBar=bkFocus?`<div class="row" style="background:var(--soft);border:1px solid var(--line);border-radius:8px;margin-bottom:12px;padding:10px 16px;gap:10px;align-items:center"><span>Showing backups of only <b>${esc(bkFocus)}</b></span><span class="sp"></span><button type="button" class="b" data-a="unfocus">Show all devices</button></div>`:"";
  $("#bkList").innerHTML=focusBar+(filtered.length?g.map(d=>{
    const f=d.count?d.latest:null, older=Math.max(0,(d.count||0)-1);
    const info=f?`${d.count} saved version${d.count===1?"":"s"} &middot; last backup ${esc(fmtBdDateTime(f.time))}`:"No configuration backup saved yet.";
    return `<div class="group">
      <h3><input type="checkbox" class="bksel op" value="${esc(d.name)}"${f&&selBk.has(d.name)?" checked":""}${f?"":" disabled"} aria-label="Select ${esc(d.name)}">
        <button class="link tree-open" data-device-id="${esc(d.device_id||"")}" ${bkAttr("tree",d.name,"")}>${FOLDER_IC}${esc(d.name)}</button>
        <span>${d.device_ip?esc(d.device_ip)+" · ":""}${info}</span>
        ${f?`<button type="button" class="link d adm" ${bkAttr("delall",d.name,"")}>Delete all versions</button>`:""}
      </h3>
      ${f?bkRow(d.name,f,d.previous,true):""}
      <div class="older"></div><div class="device-tree" data-tree="${esc(d.name)}" hidden></div>
      ${older?`<div class="row"><button class="link" ${bkAttr("more",d.name,"")} data-n="${older}" aria-expanded="false">Show older versions (${older})</button></div>`:""}
    </div>`;
  }).join("")+bar
  :(bkData.length?`<div class="empty"><b>No matching backups</b>Try another device name or backup date.</div>`:`<div class="empty"><b>No devices yet</b>Add a device first, then its dated backup folders will appear here.<div class="empty-act"><a class="b p" href="/devices">Go to Device Inventory</a></div></div>`));
  updBk();
  if(targetBackupDevice!==null){
    const device=devs.find(x=>x.id===targetBackupDevice);targetBackupDevice=null;
    if(device){api("/api/backup-tree/"+device.id).then(async tree=>{
      if(!tree.device)return toast("No configuration backup saved yet.",{type:"info"});
      // Ensure the target device is visible even if the Backups tab had a search/filter active.
      if(bkSearchInput && bkSearchInput.value){bkSearchInput.value="";}
      /* show ONLY the clicked device (other devices are hidden until "Show all devices") */
      if(bkData.some(x=>x.count&&x.name===tree.device)){bkFocus=tree.device;selBk.clear();PAGES.backups=1;renderBackups()}
      const group=[...document.querySelectorAll("#bkList .group")].find(g=>g.querySelector(".tree-open")?.dataset.d===tree.device);
      if(group){
        const box=group.querySelector(".device-tree");
        box.hidden=false;box.dataset.loaded="1";
        await renderDeviceTree(tree,box);
        const latestFile=box.querySelector("[data-latest-file='1']");
        if(latestFile){
          for(let el=latestFile.closest("details");el;el=el.parentElement?.closest("details"))el.open=true;
          latestFile.classList.add("latest-jump-highlight");
          latestFile.scrollIntoView({behavior:"smooth",block:"center"});
          window.setTimeout(()=>latestFile.classList.remove("latest-jump-highlight"),3500);
        }else{
          group.scrollIntoView({behavior:"smooth",block:"start"});
        }
      }
    }).catch(err=>toast(err.message,{type:"error"}))}
  }
}
if(PAGE==="backups"){
  const tabs=document.querySelectorAll(".backup-tabs button");
  function showBackupView(){
    const active=location.hash==="#search"?"cfgForm":location.hash==="#ip-search"?"ipSearchForm":"folderPanel";
    tabs.forEach(tab=>{
      const id=tab.getAttribute("aria-controls");
      document.getElementById(id).hidden=id!==active;
      tab.setAttribute("aria-pressed",String(id===active));
    });
    window.dispatchEvent(new CustomEvent("backup:view",{detail:active}));
  }
  tabs.forEach(tab=>tab.addEventListener("click",()=>{
    const panel=tab.getAttribute("aria-controls");
    const hash=panel==="cfgForm"?"#search":panel==="ipSearchForm"?"#ip-search":"";
    history.replaceState(history.state,"",location.pathname+location.search+hash);
    showBackupView();
    $(panel==="cfgForm"?"#cfgQ":panel==="ipSearchForm"?"#ipSearchQ":"#bkSearch").focus({preventScroll:true});
  }));
  window.addEventListener("hashchange",showBackupView);
  showBackupView();
}
const bkSearchInput=$("#bkSearch");
if(bkSearchInput){bkSearchInput.addEventListener("input",()=>{bkFocus=null;PAGES.backups=1;renderBackups()});}
const bkSearchClear=$("#bkSearchClear");
if(bkSearchClear){bkSearchClear.addEventListener("click",()=>{if(bkSearchInput)bkSearchInput.value="";bkFocus=null;PAGES.backups=1;renderBackups();bkSearchInput?.focus()});}
/* ---- Config search (#cfgForm): operators and administrators find text in the saved configurations of every device (/api/config-search):
   the newest configuration when it has the text, otherwise the newest older version that has it ---- */
/* wrap every search piece in <mark>, ignoring case; the text is escaped piece by piece */
function cfgMark(text,terms){
  const low=text.toLowerCase(),hit=new Array(text.length).fill(false);
  terms.forEach(t=>{for(let i=low.indexOf(t);t&&i>=0;i=low.indexOf(t,i+t.length))hit.fill(true,i,i+t.length)});
  let out="",i=0;
  while(i<text.length){let j=i;while(j<text.length&&hit[j]===hit[i])j++;out+=hit[i]?`<mark>${esc(text.slice(i,j))}</mark>`:esc(text.slice(i,j));i=j}
  return out;
}
function cfgRender(r){
  const masked=!document.body.classList.contains("r-admin");
  const n=(x,w)=>`${x.toLocaleString()} ${w}${x===1?"":"s"}`;
  const old=r.matched-r.in_newest;
  const head=r.matched
    ?`<b>${r.matched.toLocaleString()}</b> of ${n(r.searched,"device")} match (${n(r.lines,"line")})`+(old?` &middot; ${old.toLocaleString()} only in an older version`:"")
    :`No match in ${n(r.versions,"saved configuration")} of ${n(r.searched,"device")}`;
  const notes=[r.partial?"The search stopped early to keep the server responsive; narrow the text to search every device.":"",
    r.more?`Showing the first ${r.rows.length}; ${r.more.toLocaleString()} more device${r.more===1?"":"s"} also match.`:"",
    masked?"Passwords, keys and communities are hidden, so they are not searched.":""].filter(Boolean);
  $("#cfgOut").innerHTML=`<div class="cfg-sum"><span>${head}</span>${notes.map(n=>`<span class="t">${esc(n)}</span>`).join("")}</div>`+
    r.rows.map(d=>`<div class="cfg-dev"><div class="cfg-dh"><button class="link" type="button" data-cfg-view data-d="${esc(d.device)}" data-f="${esc(d.file)}">${esc(d.device)}</button>${d.newest?`<span class="cfg-age new">Newest</span>`:`<span class="cfg-age old" title="Not in the newest configuration of this device">Older version</span>`}<span class="t">${d.count} line${d.count===1?"":"s"} &middot; ${esc(fmtBdDateTime(d.time))}</span></div>`+
      `<pre class="cfg-lines">${d.lines.map(l=>`<span class="ln">${l.n}</span>${cfgMark(l.text,r.terms)||" "}`).join("\n")}</pre>`+
      (d.count>d.lines.length?`<div class="t cfg-more">and ${d.count-d.lines.length} more line${d.count-d.lines.length===1?"":"s"}: open the configuration to see them</div>`:"")+`</div>`).join("");
}
const cfgForm=$("#cfgForm");
if(cfgForm){
  cfgForm.addEventListener("submit",async e=>{
    e.preventDefault();
    const q=$("#cfgQ").value.trim(),go=$("#cfgGo");
    if(!q){$("#cfgQ").focus();return}
    go.disabled=true;go.textContent="Searching…";$("#cfgClear").hidden=false;
    $("#cfgOut").innerHTML='<div class="loading-block" role="status"><span class="spin"></span>Searching configurations…</div>';
    try{cfgRender(await api("/api/config-search",J("POST",{q})))}
    catch(err){$("#cfgOut").innerHTML=err.status===400?`<div class="cfg-sum"><span class="t">${esc(err.message)}</span></div>`:errorState("Could not search the configurations",err)}
    finally{go.disabled=false;go.textContent="Search"}
  });
  $("#cfgClear").onclick=()=>{$("#cfgQ").value="";$("#cfgOut").innerHTML="";$("#cfgClear").hidden=true;$("#cfgQ").focus()};
  $("#cfgOut").addEventListener("click",e=>{const b=e.target.closest("[data-cfg-view]");if(b)viewFile(b.dataset.d,b.dataset.f)});
}
/* Network-aware search uses an explicit server scan session. Paging never rereads backups. */
const ipSearchForm=$("#ipSearchForm");
if(ipSearchForm){
  let state=null, seq=0, busy=false, size=10;
  const out=$("#ipSearchOut"), go=$("#ipSearchGo"), clear=$("#ipSearchClear");
  const num=n=>Number(n||0).toLocaleString();
  const sourceButton=(r,label)=>`<button type="button" class="link ip-source" aria-label="${esc("Open "+r.device+" backup "+r.file+", line "+r.line)}" data-ip-view data-d="${esc(r.device)}" data-f="${esc(r.file)}" data-line="${esc(r.line)}" data-key="${esc(r.digest)}">${esc(label)}</button>`;
  const allVersions=$("#ipAllVersions");
  let snmp=true;
  const modes=ipSearchForm.querySelectorAll("[data-ip-source]");
  function chooseSource(source){
    snmp=source==="snmp";
    if(snmp)allVersions.checked=false;
    modes.forEach(b=>b.setAttribute("aria-pressed",String(b.dataset.ipSource===source)));
    list.setAttribute("aria-label",snmp?"SNMP IP suggestions":"Indexed backup IP suggestions");
    $("#ipVersionHelp").textContent=snmp?"Latest SNMP readings. Use ::/0 for all IPv6 addresses.":allVersions.checked?
      "All saved versions are included. Duplicate checks are off for history.":"Most recent matching backup per device.";
    resetSearch(false);
  }
  modes.forEach(b=>b.addEventListener("click",()=>{if(b.getAttribute("aria-pressed")!=="true")chooseSource(b.dataset.ipSource)}));
  allVersions.addEventListener("change",()=>chooseSource("backups"));
  function renderSnmp(r){
    const c=r.coverage;
    const status={up:["Up","up"],down:["Down","down"],"admin-down":["Admin Down","admin"]};
    const stamp=new Intl.DateTimeFormat("en-GB",{timeZone:"Asia/Dhaka",day:"numeric",month:"short",hour:"2-digit",minute:"2-digit"});
    const rows=r.rows.map(m=>{
      const [label,tone]=status[m.state]||["Unknown","unknown"];
      const address=m.address+(m.prefix_length==null?"":"/"+m.prefix_length);
      return `<tr>
        <td><a class="sd-link" href="/devices/${m.device_id}" title="${esc(m.device_ip)}">${esc(m.device)}</a></td>
        <td class="m" data-label="Interface">${esc(m.interface)}</td>
        <td class="m" data-label="IP">${esc(address)}${m.context?`<small>Context ${esc(m.context)}</small>`:""}</td>
        <td>${esc(m.description||"—")}</td>
        <td><span class="sd-badge ${tone}" title="Last checked ${stamp.format(new Date(m.polled_at))} BDT">${label}</span></td>
      </tr>`;
    }).join("");
    const empty=c.devices?"No assigned IPs matched the available SNMP readings.":"No recent SNMP addresses. Run Poll SNMP on a device or enable periodic SNMP polling.";
    const pager=r.pages>1||r.count>10?`<div class="ip-search-pager" tabindex="-1">
      <span>Page ${num(r.page)} of ${num(r.pages)} · ${num(r.count)} addresses</span><span class="sp"></span>
      <label>Rows <select data-ip-size aria-label="SNMP rows per page">${[10,50,100].map(n=>`<option${r.size===n?" selected":""}>${n}</option>`).join("")}</select></label>
      <button class="b" type="button" data-ip-page="${r.page-1}" data-ip-nav="prev" ${r.page===1?"disabled":""}>Previous</button>
      <button class="b" type="button" data-ip-page="${r.page+1}" data-ip-nav="next" ${r.page>=r.pages?"disabled":""}>Next</button></div>`:"";
    out.innerHTML=`<section class="snmp-results" aria-label="SNMP search results">
      <header><div><h2>Search results</h2><span>${num(r.interfaces)} matching interface${r.interfaces===1?"":"s"} · ${num(r.devices)} router${r.devices===1?"":"s"}</span></div>
      <span>Last saved SNMP status · Up first</span></header>
      ${rows?`<div class="snmp-result-table"><table aria-label="Matching SNMP interfaces"><thead><tr>
      <th>Router Name</th><th>Interface</th><th>IP</th><th>Description</th><th>Up / Down</th></tr></thead><tbody>${rows}</tbody></table></div>${pager}`:`<p class="sd-empty">${empty}</p>`}
      <p class="ip-search-note">${num(c.devices)} of ${num(c.total)} devices with usable IPs · Last ${r.minutes} min · Prefix shown when reported.</p>
    </section>`;
  }
  function resetSearch(clearInput){
    closeSuggestions();seq++;busy=false;go.disabled=false;go.textContent="Search";state=null;
    out.innerHTML="";out.removeAttribute("aria-busy");input.removeAttribute("aria-invalid");
    if(clearInput)input.value="";
    clear.hidden=!input.value;
    if(dupPanel.hidden){dupPanel.hidden=false;loadDuplicates({refresh:true})}
    input.focus();
  }
  const kindLabel=k=>k==="assigned"?"Assigned IP":k==="acl"?"ACL":k==="route"?"Route":"Reference";
  function searchOverview(r){
    const networks=r.networks||[], kinds=r.kinds||{};
    const cidr=!!r.prefix_network, series=r.partial_octets;
    const title=r.relation==="auto"?"Expanded search":series?"Address series":
      cidr&&r.exact_networks?"Exact subnet found":cidr&&r.matches?"Matches inside subnet":
      r.latest_assignments?"IP assigned in latest backup":r.exact_assignments?"Saved assignment found":r.matches?"IP referenced":
      networks.length?"Network match only":r.complete?"No direct match":"No direct match yet";
    const counts=[["Assignments",kinds.assigned],["Routes",kinds.route],["ACLs",kinds.acl],["References",kinds.reference]];
    function networkRow(n){
      const source=n.newest?"Latest":n.latest_unverified?"Latest unverified":"Earlier backup";
      const match=n.network===r.prefix_network?"Exact subnet":n.relation.startsWith("network contains")?"Covers query":
        n.kind==="assigned"?"Interface subnet":n.relation==="network within query"?"Inside block":"Network";
      return `<div class="ip-network-row">
        <div><b class="m">${esc(n.network)}</b><small>${match}</small></div>
        <div>${sourceButton(n,n.device+" · Line "+n.line)}<small>${esc([n.interface,n.vrf&&"VRF "+n.vrf].filter(Boolean).join(" · ")||kindLabel(n.kind))}</small></div>
        <div><span>${n.kind==="assigned"?"Interface IP "+esc(n.address):kindLabel(n.kind)}</span><small>${source}${n.disabled?" · Disabled":""}</small></div>
      </div>`;
    }
    return `<section class="ip-overview" aria-label="Search analysis">
      <div class="ip-analysis-head"><strong>${title}</strong><span>${r.scope==="history"?"All versions":"Most recent match per device"}${r.complete?"":" · Partial results"}</span></div>
      <div class="ip-breakdown">${counts.map(([label,count])=>`<div><b>${num(count)}</b>${count===1?label.slice(0,-1):label}</div>`).join("")}</div>
      ${networks.length?`<div class="ip-networks"><b>Matching networks</b>
        <p>Network coverage alone does not confirm an IP assignment.</p>
        ${networks.slice(0,2).map(networkRow).join("")}
        ${networks.length>2?`<details><summary>Show ${networks.length-2} more network examples</summary>${networks.slice(2).map(networkRow).join("")}</details>`:""}
        ${r.networks_limited?'<small>Showing the top network examples. Narrow your search for more detail.</small>':""}
      </div>`:""}
    </section>`;
  }
  function renderIP(r){
    const provisional=!r.duplicate_complete;
    const duplicateValue=r.scope==="history"?"Not evaluated":r.duplicate_candidates?num(r.duplicate_candidates):provisional?"—":"0";
    const duplicateLabel=r.scope==="history"?"History search":provisional?"Provisional candidates":"Duplicate IP candidates";
    const coverage=r.complete?"Scan complete":r.done?"Coverage incomplete":"Scan paused · continue";
    const notes=[];
    if(!r.done)notes.push("Continue to examine the remaining saved backups.");
    if(r.skipped||r.scan_error)notes.push(`Coverage incomplete: ${num(r.skipped)} unreadable file/folder(s)${r.scan_error?"; scan interrupted":""}.`);
    if(r.duplicate_budget_reached)notes.push("Duplicate tracking budget reached. Narrow the query for a complete duplicate check.");
    if(r.owner_uncertain)notes.push("Some matching assignments have only backup-folder identity; duplicate candidates may refer to the same device.");
    if(r.vrf_uncertain)notes.push("Some matching configured hosts have unknown or ambiguous VRF scope; duplicate coverage is incomplete.");
    if(r.older_evicted)notes.push(`Rows before ${num(r.retained_from)} are no longer retained. Restart the search to review earlier results.`);
    const relationClass=value=>value==="network contains query"||value==="network contains IP"||value==="network overlap"?" overlap":"";
    const relationLabel=value=>value==="network contains query"?"Contains searched block":value==="network contains IP"?"Contains IP":value==="network overlap"?"Overlapping range":value;
    const exactAssignment=value=>value==="exact assigned host/prefix"||value==="exact assigned host, different prefix"||value==="exact host";
    const peerLabel=peer=>peer.device+" · "+peer.interface+(peer.owner_verified?"":" (owner unverified)");
    const peerCount=item=>`${item.duplicate_peer_count_complete?"":"At least "}${num(item.duplicate_peer_count)} other interface${item.duplicate_peer_count===1?"":"s"} · ${num(item.duplicate_verified_device_count)} verified matching device${item.duplicate_verified_device_count===1?"":"s"}${item.duplicate_unverified_folder_count?' · '+num(item.duplicate_unverified_folder_count)+' unverified folder(s)':""}`;
    const groups=new Map();
    for(const item of r.rows){const key=item.device_group||("untracked:"+item.device);if(!groups.has(key))groups.set(key,[]);groups.get(key).push(item)}
    const rows=[...groups].map(([,items])=>{const device=items[0].device;return`<section class="ip-device-group" aria-label="${esc(device)} matches">
      <header class="ip-device-heading"><b>${esc(device)}${r.scope==="latest_first"?'<span class="cfg-age '+(items[0].newest?'new':'old')+'">'+(items[0].newest?'Latest':items[0].latest_unverified?'Latest unverified':'Previously found · not in latest')+'</span>':""}</b><small>${new Set(items.map(x=>x.device)).size>1?"Includes older device names · ":""}${num(items.length)} ${items.length===1?"match":"matches"} on this page</small></header>
      <ul class="ip-device-lines">${items.map(item=>`<li class="ip-match${item.duplicate_candidate?' ip-candidate-row':''}">
        <div class="ip-match-primary">${sourceButton(item,"Line "+item.line)}<div class="ip-match-config"><code class="ip-line-preview" title="Open line number for full original configuration">${cfgMark(item.text,[String(item.token||"").toLowerCase()])}</code>${item.interface?`<small class="ip-interface"><span>Interface:</span> <span class="m">${esc(item.interface)}</span></small>`:""}${item.duplicate_candidate?`<div class="ip-peer-preview"><span>Also assigned:</span> ${(item.duplicate_peers||[]).slice(0,2).map(peer=>sourceButton(peer,peerLabel(peer))).join(' · ')}${item.duplicate_peer_count>2?' · +'+num(item.duplicate_peer_count-2)+' more':""}<small>${esc(peerCount(item))}</small></div>`:""}</div></div>
        <div class="ip-match-meta"><span class="ip-kind ${item.kind==="assigned"?"assigned":"reference"}">${esc(kindLabel(item.kind))}</span>${relationClass(item.relation)?'<span class="ip-relation overlap">'+esc(relationLabel(item.relation))+'</span>':item.kind==="assigned"&&exactAssignment(item.relation)?'<span class="ip-kind reference">'+esc(item.relation==="exact assigned host, different prefix"?"Exact host · mask differs":item.relation==="exact assigned host/prefix"?"Exact host/prefix":"Exact host")+'</span>':""}${item.duplicate_candidate?'<span class="ip-duplicate-badge">'+(item.duplicate_identity_uncertain?"Possible duplicate · owner unknown":"Duplicate candidate")+'</span>':""}
        ${r.scope==="history"?'<span class="cfg-age '+(item.newest?'new':'old')+'">'+(item.newest?'Newest':'Older version')+'</span>':r.scope==="latest_first"&&!item.newest?'<span class="ip-history-date">'+esc(fmtBdDateTime(item.time)||item.time)+'</span>':""}
        <details class="ip-line-details"><summary>Details</summary><dl>
          <dt>Address</dt><dd><span class="m">${esc(item.address)}</span>${item.network?' · '+esc(item.network):""}</dd>
          <dt>Match</dt><dd>${esc(item.relation)}${item.disabled?' · Configured disabled':""}</dd>
          <dt>Interface</dt><dd class="m">${esc(item.interface||"—")}</dd>
          <dt>VRF / VLAN</dt><dd><span title="${esc(item.vrf_source||"Not an interface assignment")}">${esc(item.vrf||"—")}</span> / ${esc(item.vlan||"—")}</dd>
          <dt>Backup</dt><dd>${esc(item.device)} · ${esc(fmtBdDateTime(item.time)||item.time)} · <span class="m">${esc(item.file)}</span></dd>
          <dt>Device identity</dt><dd>${item.owner_verified?(r.scope==="history"?"Stable owner in retained logs; historical file owner not independently verified":"Verified by backup log"):"Backup folder identity only"}</dd>
          ${(item.duplicate_peers||[]).length?'<dt>Duplicate peers</dt><dd>'+(item.duplicate_peers||[]).map(peer=>'<span class="ip-peer">'+sourceButton(peer,peerLabel(peer))+(peer.network&&peer.network!==item.network?' · '+esc(peer.network):" ")+'</span>').join("")+'<small class="ip-peer-count">'+esc(peerCount(item))+(item.duplicate_peer_examples_limited?' · Showing '+num(item.duplicate_peers.length)+' examples; search this exact IP and page through results for all matching evidence.':"")+'</small><small class="ip-peer-count">Same VRF name does not prove a shared network. Redundancy or anycast may be intentional.</small></dd>':""}
        </dl></details></div></li>`).join("")}</ul></section>`}).join("");
    const from=r.rows.length?(r.page-1)*r.size+1:0, to=r.rows.length?from+r.rows.length-1:0;
    out.innerHTML=`<div class="ip-search-summary" tabindex="-1" id="ipSummary"><div class="ip-summary-main"><b class="m" id="ipNormalizedQuery">${esc(r.query)}</b><span>${num(r.matches)} ${r.done?"matches":"matches so far"} · ${num(r.matched_devices)} ${r.scope==="history"?"logged device identities":r.matched_devices_complete?"devices":"verified matching devices"}${r.matched_unverified_folders?' · '+num(r.matched_unverified_folders)+' unverified folders':""}${r.matched_devices_overflow?' · device count incomplete':""}${r.scope==="latest_first"?' · '+num(r.matched_current_devices)+' latest · '+num(r.matched_historical_devices)+' previously found'+(r.matched_latest_unverified_devices?' · '+num(r.matched_latest_unverified_devices)+' latest unverified':""):""}</span></div><span class="ip-coverage ${r.complete?"complete":"partial"}">${esc(coverage)}</span></div>
      ${r.partial_octets?`<p class="ip-search-note">IP series · ${r.prefix_octets?'Prefix '+esc(r.prefix_octets)+(r.suffix?' or ':''):''}${r.suffix?'Suffix '+esc(r.suffix):''}</p>`:r.suffix?`<p class="ip-search-note">${r.prefix_network?'Prefix '+esc(r.prefix_network)+' or ':''}Suffix ${esc(r.suffix)}</p>`:r.prefix_network&&r.query!==r.prefix_network?`<p class="ip-search-note">Searched block ${esc(r.prefix_network)}</p>`:""}
      ${searchOverview(r)}
      ${r.partial_octets?"":`<div class="ip-search-note ip-match-scope">
        <span>${r.relation==="auto"?"Includes broader networks and default routes.":r.prefix_network?"Results below match addresses or subnets inside the block.":"Results below match this IP directly."}</span>
        <button type="button" class="link" data-ip-scope>${r.relation==="auto"?"Show direct matches only":"Include broader networks"}</button>
      </div>`}
      <p class="ip-search-note ip-duplicate-summary"><span>${esc(duplicateLabel)}: <b>${esc(duplicateValue)}</b> · ${num(r.files)} backups checked${r.indexed_negatives?" ("+num(r.indexed_negatives)+" verified index skips)":""}</span></p>
      ${notes.map(n=>`<p class="ip-search-note actionable">${esc(n)}</p>`).join("")}
      ${r.skipped_examples?.length?`<details class="ip-search-note"><summary>Unreadable backup examples (${r.skipped_examples.length} of ${r.skipped})</summary><ul>${r.skipped_examples.map(x=>`<li>${esc(x.device)}${x.file?"/"+esc(x.file):""} — ${esc(x.reason)}</li>`).join("")}</ul></details>`:""}
      <p class="ip-search-note">Results come from saved configurations. Duplicate candidates share an assigned IP and VRF in the latest backups. Redundancy may be intentional.</p>
      <p class="ip-search-note" id="ipSearchProgress" role="status" hidden></p>
      ${rows?`<div class="ip-results" aria-label="IP and subnet search results">${rows}</div>`:`<div class="empty"><b>${r.done?"No matching addresses in examined backups":"No matches found in this scan step"}</b></div>`}
      <div class="ip-search-pager" tabindex="-1"><span>Showing ${num(from)}–${num(to)} of ${num(r.matches)} found</span><span class="sp"></span>
        <label>Rows <select aria-label="IP search rows per page" data-ip-size>${[10,50,100].map(n=>`<option value="${n}"${n===r.size?" selected":""}>${n}</option>`).join("")}</select></label>
        <button type="button" class="b" data-ip-page="${r.page-1}" data-ip-nav="prev"${r.page<=r.first_page?" disabled":""}>Previous</button>
        <button type="button" class="b" data-ip-page="${r.page+1}" data-ip-nav="next"${r.page>=r.last_page?" disabled":""}>Next</button>
        ${r.more_scan?'<button type="button" class="b p" data-ip-continue>Continue search</button>':""}</div>
      <p class="ip-search-note ip-expiry">Results expire after 10 minutes of inactivity.</p>`;
  }
  const dupPanel=$("#ipDuplicatePanel"),dupOut=$("#ipDuplicateOut"),dupRefresh=$("#ipDuplicateRefresh");
  let dupSeq=0,dupState=null,dupPage=1,dupGroup=null,dupGroupPage=1,dupBusy=false;
  const dupPortStatus=m=>{
    const status=m.port_status||{state:"unknown",reason:"Port reading unavailable"};
    const reason=(status.reason||"Last saved port reading").replace(/SNMP /g,"").replace(/IF-MIB/g,"port").replace(/^reading/,"Reading").replace(/^polling/,"Polling").replace(/^disabled$/,"Polling disabled").replace(/^state/,"State");
    const label=({up:"Up",down:"Down","admin-down":"Admin Down"})[status.state]||"Unknown";
    const tone=({up:"up",down:"down","admin-down":"admin"})[status.state]||"unknown";
    const at=status.read_at?new Date(status.read_at):null;
    const stamp=at&&!Number.isNaN(at.getTime())?at.toLocaleString("en-GB",{timeZone:"Asia/Dhaka",day:"numeric",month:"short",hour:"2-digit",minute:"2-digit"})+" BDT":"";
    return `<div class="ip-dup-port-status"><span class="ip-dup-port-badge ${tone}" title="${esc(reason)}">${esc(label)}</span>${stamp?`<small>Last checked: ${esc(stamp)}</small>`:""}${tone==="unknown"?`<small>${esc(reason)}</small>`:""}</div>`;
  };
  const dupDevice=m=>m.source_verified&&Number.isSafeInteger(m.device_id)&&m.device_id>0
    ?`<a class="ip-dup-device-link" href="/devices/${m.device_id}" title="Open Device Details">${esc(m.device)}</a>`
    :esc(m.device);
  const dupAddress=m=>{
    // The saved evidence supplies a host address and (when known) its canonical network.
    // Keep the configured host bits; the network contributes only the known prefix length.
    const address=typeof m.address==="string"?m.address:"";
    const network=typeof m.network==="string"?m.network:"";
    const mask=network.match(/^([^/]+)\/(0|[1-9]\d{0,2})$/);
    const known=address&&mask&&address.includes(":")===mask[1].includes(":")&&Number(mask[2])<=(address.includes(":")?128:32);
    const assigned=address?(address+(known?"/"+mask[2]:"")):"—";
    return `<small class="ip-dup-address"><span class="m">${esc(m.interface)}</span><span class="ip-dup-assigned">Assigned IP: <strong class="m">${esc(assigned)}</strong></span>${known&&network!==assigned?`<span class="ip-dup-network">Subnet: <span class="m">${esc(network)}</span></span>`:!known?`<span class="ip-dup-prefix-missing">Prefix not recorded</span>`:""}</small>`;
  };
  const dupMember=m=>`<li class="ip-dup-member"><div><b>${dupDevice(m)}</b> <small class="m">${esc(m.device_ip)}</small>${dupAddress(m)}</div>${dupPortStatus(m)}<div class="ip-dup-source">${(m.source_verified||m.source_status==="not verified on page")?sourceButton(m,(m.source_verified?"Line ":"Verify line ")+m.line):'<span class="ip-search-note">'+esc(m.source_status||"Source unverified")+'</span>'}<small>${esc(fmtBdDateTime(m.time)||m.time)}</small></div></li>`;
  function renderDuplicates(r){
    if(r.state==="unavailable"||r.state==="changed"){
      dupOut.innerHTML='<p class="ip-search-note" role="status">'+(r.state==="changed"?"Analysis updated. Reload the latest snapshot.":"Analysis will start automatically in the background. No complete result is available yet.")+'</p>';
      return;
    }
    const c=r.coverage||{},known=c.complete&&r.state==="ready";
    const count=known||r.candidates>0?num(r.candidates):"—";
    const label=c.stale?"Stale snapshot":r.state==="building"?"Scanning · provisional":known?"Scan complete":"Partial coverage";
    const notes=[`${num(c.scanned)} / ${num(c.total)} eligible device groups checked`];
    if(c.unverified_folders)notes.push(num(c.unverified_folders)+" unverified folders excluded");
    if(c.unavailable)notes.push(num(c.unavailable)+" unavailable/deferred device groups");
    if(c.unknown_vrf)notes.push(num(c.unknown_vrf)+" assignments with unknown VRF excluded");
    if(c.capacity)notes.push("Analysis capacity reached; use IP Search for further evidence");
    const stamp=c.as_of?new Date(c.as_of*1000).toLocaleString("en-GB",{timeZone:"Asia/Dhaka",year:"numeric",month:"short",day:"numeric",hour:"2-digit",minute:"2-digit"})+" BDT":"";
    const summary=`<div class="ip-dup-summary"><div><strong>${esc(count)}</strong> <span>${r.state==="building"||!known?"observed candidates":"candidate groups"}</span><small>${esc(notes.join(" · "))}</small></div><span class="ip-coverage ${known?"complete":"partial"}">${esc(label)}</span></div><p class="ip-search-note">As of ${esc(stamp||"—")}. Port state is the last saved reading, not a live check. Same VRF name does not prove a shared network; redundancy or anycast may be intentional.</p>`;
    const pages=Math.max(1,Math.ceil((r.group?r.member_count:r.candidates)/r.size));
    const pager=`<div class="ip-search-pager"><span>Page ${num(r.page)} of ${num(pages)}</span><span class="sp"></span><button type="button" class="b" data-dup-page="${r.page-1}"${r.page<=1?" disabled":""}>Previous</button><button type="button" class="b" data-dup-page="${r.page+1}"${r.page>=pages?" disabled":""}>Next</button></div>`;
    if(r.group){
      dupOut.innerHTML=summary+`<button type="button" class="b" data-dup-back>All candidates</button><section class="ip-dup-group"><header><b class="m">${esc(r.address)}</b><span>VRF ${esc(r.vrf)} · ${num(r.member_count)} interfaces</span></header><ul>${(r.members||[]).map(dupMember).join("")}</ul></section>`+pager;
      return;
    }
    const groups=(r.groups||[]).map(g=>`<section class="ip-dup-group"><header><b class="m">${esc(g.address)}</b><span>VRF ${esc(g.vrf)} · ${num(g.member_count)} interfaces</span></header><ul>${g.members.map(dupMember).join("")}</ul>${g.member_count>g.members.length?`<button type="button" class="b" data-dup-group="${esc(g.id)}">All ${num(g.member_count)} interfaces</button>`:""}</section>`).join("");
    dupOut.innerHTML=summary+(groups?groups+pager:`<p class="ip-search-note">${known?"No duplicate candidates found in the checked latest backups.":"No candidates observed yet; analysis is incomplete."}</p>`);
  }
  async function loadDuplicates({page=1,group=null,refresh=false}={}){
    if(!dupPanel||dupPanel.hidden||ipSearchForm.hidden||dupBusy)return;
    const active=++dupSeq;
    dupBusy=true;dupRefresh.disabled=true;dupOut.setAttribute("aria-busy","true");
    const params=new URLSearchParams({page:String(page),size:"10"});
    if(group)params.set("group",group);
    if(!refresh&&dupState?.coverage?.generation)params.set("generation",dupState.coverage.generation);
    try{
      const r=await api("/api/config-ip-duplicates?"+params);
      if(active!==dupSeq)return;
      if(!group)dupPage=page;else dupGroupPage=page;
      dupGroup=group;dupState=r;renderDuplicates(r);
    }catch(error){if(active===dupSeq)dupOut.innerHTML=errorState("Duplicate analysis unavailable",error)}
    finally{if(active===dupSeq){dupBusy=false;dupRefresh.disabled=false;dupOut.removeAttribute("aria-busy")}}
  }
  dupRefresh.onclick=()=>loadDuplicates({refresh:true});
  dupOut.addEventListener("click",e=>{
    const source=e.target.closest("[data-ip-view]");
    if(source){viewFile(source.dataset.d,source.dataset.f,Number(source.dataset.line),source.dataset.key);return;}
    const g=e.target.closest("[data-dup-group]");
    if(g){loadDuplicates({group:g.dataset.dupGroup});return}
    if(e.target.closest("[data-dup-back]")){loadDuplicates({page:dupPage});return}
    const next=e.target.closest("[data-dup-page]");if(next&&!next.disabled)loadDuplicates({page:Number(next.dataset.dupPage),group:dupGroup});
  });
  window.addEventListener("backup:view",e=>{if(e.detail==="ipSearchForm"&&!dupPanel.hidden)loadDuplicates({refresh:true})});
  if(!ipSearchForm.hidden)loadDuplicates({refresh:true});
  const ipValidationMessage="Enter a valid IP address, subnet or partial IP";
  function invalidIPInput(message=ipValidationMessage){
    state=null;clear.hidden=false;
    out.innerHTML=`<p class="ip-search-note actionable" role="alert">${esc(message)}</p>`;
    $("#ipSearchQ").setAttribute("aria-invalid","true");
  }
  async function requestIP(action,page=1,focusSelector=null,relation="direct"){
    if(busy)return;
    if(action==="start"){
      const q=$("#ipSearchQ").value.trim();
      if(!q||!(/^[0-9a-fA-F:./]+$/.test(q))||(!q.includes(":")&&!(/^[0-9./]+$/.test(q)))){invalidIPInput();return}
      $("#ipSearchQ").removeAttribute("aria-invalid");
      dupPanel.hidden=true;
    }
    const id=++seq;
    busy=true;go.disabled=true;clear.hidden=false;if(action==="start")go.textContent="Searching…";
    const payload=snmp?{q:action==="start"?input.value.trim():state.query,page,size}:action==="start"?{action,q:$("#ipSearchQ").value.trim(),relation,scope:allVersions.checked?"history":"latest_first",page:1,size}:
      {action,token:state.token,page,size};
    if(action==="start"){state=null;out.innerHTML='<div class="loading-block" role="status"><span class="spin"></span>Searching '+(snmp?'SNMP readings':'saved configurations')+'…</div>'}
    else {
      out.setAttribute("aria-busy","true");out.querySelectorAll("button,select").forEach(el=>el.disabled=true);
      const progress=$("#ipSearchProgress");if(progress){progress.hidden=false;progress.textContent=action==="continue"?"Scanning next saved backups…":"Loading result page…"}
    }
    try {
      const next=await api(snmp?"/api/snmp/ip-search":"/api/config-ip-search",J("POST",payload));
      if(id!==seq)return;
      state=next;snmp?renderSnmp(next):renderIP(next);
      if(focusSelector){const target=out.querySelector(focusSelector);(target&&!target.disabled?target:out.querySelector(".ip-search-pager"))?.focus({preventScroll:true})}
    }catch(err){
      if(id!==seq)return;
      if(state){snmp?renderSnmp(state):renderIP(state);out.insertAdjacentHTML("afterbegin",`<div class="cfg-sum" role="alert">${esc(err.message)}</div>`)}
      else if(action==="start"&&err.status===400)invalidIPInput(err.message||ipValidationMessage);
      else out.innerHTML=errorState("Could not search IP / subnet",err);
    }finally{
      if(id===seq){busy=false;go.disabled=false;go.textContent="Search";out.removeAttribute("aria-busy")}
    }
  }
  const input=$("#ipSearchQ"), panel=$("#ipSuggestPanel"), list=$("#ipSuggestions"), suggestionStatus=$("#ipSuggestStatus");
  let suggestSeq=0, suggestTimer, suggestItems=[], suggestActive=-1;
  function closeSuggestions(){
    suggestSeq++;clearTimeout(suggestTimer);panel.hidden=true;list.innerHTML="";suggestItems=[];suggestActive=-1;
    input.setAttribute("aria-expanded","false");input.removeAttribute("aria-activedescendant");
  }
  function setActive(n){
    suggestActive=n;
    list.querySelectorAll('[role=option]').forEach((el,i)=>el.setAttribute("aria-selected",String(i===n)));
    const active=list.children[n];if(active){input.setAttribute("aria-activedescendant",active.id);active.scrollIntoView({block:"nearest"})}
  }
  function chooseSuggestion(n){
    const value=suggestItems[n];if(!value)return;
    input.value=value;closeSuggestions();input.removeAttribute("aria-invalid");input.focus();
  }
  function plausibleSuggestion(q){
    if(!q||!(/^[0-9a-fA-F:./]+$/.test(q)))return false;
    if(q.includes(":"))return true;
    const match=q.match(/^\.?([0-9]{1,3}(?:\.[0-9]{1,3}){0,3})\.?(?:\/(\d{1,2}))?$/);
    return !!match&&match[1].split(".").every(n=>Number(n)<=255&&(n==="0"||!n.startsWith("0")))&&(!match[2]||Number(match[2])<=32);
  }
  function suggestIPs(attempt=0){
    closeSuggestions();const q=input.value.trim();if(!plausibleSuggestion(q))return;
    const id=suggestSeq;
    suggestTimer=setTimeout(async()=>{
      try{
        const r=await api(snmp?"/api/snmp/ip-search":"/api/config-ip-suggestions",J("POST",snmp?{q,suggest:true}:{q}));
        if(id!==suggestSeq||input.value.trim()!==q||document.activeElement!==input||ipSearchForm.hidden)return;
        suggestItems=Array.isArray(r.ips)?r.ips.slice(0,15):[];
        list.innerHTML=suggestItems.map((ip,i)=>`<li role="option" aria-selected="false" id="ipSuggest-${i}" data-suggest="${i}">${esc(ip)}</li>`).join("");
        const retry=!suggestItems.length&&(r.building||["busy","unavailable","stale"].includes(r.coverage));
        if(snmp){
          if(!suggestItems.length)return;
          suggestionStatus.textContent="Recent SNMP addresses";
        }else if(retry&&attempt<6){
          suggestionStatus.textContent="Preparing backup suggestions… You can search now.";
          suggestTimer=setTimeout(()=>suggestIPs(attempt+1),Math.min(5000,1500*(attempt+1)));
        }else{
          suggestionStatus.textContent=suggestItems.length
            ?"Saved IPs · latest and earlier backups"+(r.coverage==="indexed"?"":" · partial index")
            :r.coverage==="indexed"?"No matching suggestions. Press Enter to search configurations.":"Suggestions incomplete. Press Enter to search configurations.";
        }
        panel.hidden=false;input.setAttribute("aria-expanded","true");
      }catch(_){if(id===suggestSeq)closeSuggestions()}
    },attempt?0:250);
  }
  input.addEventListener("input",()=>suggestIPs());
  input.addEventListener("focus",()=>suggestIPs());
  input.addEventListener("keydown",e=>{
    if(e.key==="Escape"){closeSuggestions();return}
    if(panel.hidden||!suggestItems.length)return;
    if(e.key==="ArrowDown"||e.key==="ArrowUp"){e.preventDefault();setActive(e.key==="ArrowDown"?Math.min(suggestItems.length-1,suggestActive+1):Math.max(0,suggestActive-1));}
    else if(e.key==="Enter"&&suggestActive>=0){e.preventDefault();chooseSuggestion(suggestActive)}
  });
  list.addEventListener("mousedown",e=>e.preventDefault());
  list.addEventListener("click",e=>{const item=e.target.closest("[data-suggest]");if(item)chooseSuggestion(Number(item.dataset.suggest))});
  input.addEventListener("blur",closeSuggestions);
  ipSearchForm.addEventListener("submit",e=>{e.preventDefault();closeSuggestions();requestIP("start")});
  $("#ipSearchQ").addEventListener("input",()=>$("#ipSearchQ").removeAttribute("aria-invalid"));
  clear.onclick=()=>resetSearch(true);
  out.addEventListener("click",e=>{
    const view=e.target.closest("[data-ip-view]");
    if(view){viewFile(view.dataset.d,view.dataset.f,Number(view.dataset.line),view.dataset.key);return}
    if(!state||busy)return;
    if(e.target.closest("[data-ip-scope]")){
      // A new scan is required so older backups are considered under the new rules.
      input.value=state.query;
      requestIP("start",1,"[data-ip-scope]",state.relation==="auto"?"direct":"auto");
      return;
    }
    const pg=e.target.closest("[data-ip-page]");if(pg){requestIP("page",Number(pg.dataset.ipPage),`[data-ip-nav="${pg.dataset.ipNav}"]`);return}
    if(e.target.closest("[data-ip-continue]"))requestIP("continue",state.page,"[data-ip-continue]")
  });
  out.addEventListener("change",e=>{if(e.target.matches("[data-ip-size]")&&state&&!busy){size=Number(e.target.value);requestIP("page",Math.floor((state.page-1)*state.size/size)+1,"[data-ip-size]")}});
}
/* show or hide the older versions of one device (the list is fetched only the first time it is opened) */
async function toggleOlder(btn,d){
  const box=btn.closest(".group").querySelector(".older"),n=btn.dataset.n;
  if(box.innerHTML){box.innerHTML="";btn.textContent=`Show older versions (${n})`;btn.setAttribute("aria-expanded","false");return}
  const files=await api("/api/backups/"+encodeURIComponent(d));
  box.innerHTML=files.slice(1).map((f,i)=>bkRow(d,f,files[i+2]?files[i+2].file:"",false)).join("");
  btn.textContent="Hide older versions";btn.setAttribute("aria-expanded","true");
}
function bkClick(e){
  const b=e.target.closest("button[data-a]");if(!b)return;
  const {a,d,f,p}=Object.assign({},b.dataset);
  if(a==="tree"){
    const box=b.closest(".group").querySelector(".device-tree");
    if(box.dataset.loaded==="1"){box.hidden=!box.hidden;return}
    const deviceId=b.dataset.deviceId;
    if(!deviceId){toast("This backup folder does not belong to a device in the inventory (it may have been deleted or renamed).",{type:"warning",title:"No device for this folder"});return}
    box.hidden=false;api("/api/backup-tree/"+deviceId).then(tree=>{if(tree.device!==d)tree={device:null,years:[]};box.dataset.loaded="1";renderDeviceTree(tree,box)}).catch(err=>{delete box.dataset.loaded;box.hidden=true;toast(err.message,{type:"error"})});return;
  }
  Promise.resolve(({view:()=>viewFile(d,f),diff:()=>diffFile(d,p,f),del:()=>delFile(d,f),delall:()=>delDevBk(d),more:()=>toggleOlder(b,d),unfocus:()=>{bkFocus=null;PAGES.backups=1;renderBackups()}})[a]()).catch(err=>toast(err.message,{type:"error"}));
}
$o("#bkList").addEventListener("click",bkClick);
const E=encodeURIComponent;
/* after a delete: reload the list; if one device is in focus, reopen its dated folders so the file is gone from the tree */
async function afterBkDelete(){
  if(PAGE==="device"&&devPageId!==null)loadDevicePage(devPageId);
  if(PAGE!=="backups")return;          /* the list below exists only on the Configuration Backups screen */
  await loadBackups();
  if(!bkFocus)return;
  const row=bkData.find(x=>x.name===bkFocus),box=document.querySelector("#bkList .device-tree");
  if(row&&row.device_id&&box){box.hidden=false;box.dataset.loaded="1";try{renderDeviceTree(await api("/api/backup-tree/"+row.device_id),box)}catch(err){toast(err.message,{type:"error"})}}
}
window.delFile=async(d,f)=>{if(await confirmAction({title:"Delete this backup file?",message:"This version will be removed from disk and cannot be restored.",detail:d+"  /  "+f,confirm:"Delete backup",run:()=>api(`/api/backups/${E(d)}/${f.split("/").map(E).join("/")}`,{method:"DELETE"})})){toast("The selected version was removed from disk.",{title:"Backup deleted"});sfx.play("del");afterBkDelete()}};
window.delDevBk=async d=>{if(await confirmAction({title:"Delete all versions?",message:"Every saved backup of this device will be removed from disk. This cannot be undone.",detail:d,confirm:"Delete all versions",run:()=>api(`/api/backups/${E(d)}`,{method:"DELETE"})})){toast("Every saved version of this device was removed from disk.",{title:"Backups deleted"});sfx.play("del");afterBkDelete()}};
/* select devices in the Backups tab, then download their files as a zip or delete them */
function updBk(){
  const n=[...selBk].filter(name=>bkData.some(d=>d.name===name&&d.count>0)).length;$("#bkCount").textContent=n?n+" selected":"";
  {const v=bkVisible().filter(d=>d.count>0);$("#bkAll").checked=!!v.length&&v.every(d=>selBk.has(d.name))}
  ["#bkDlSel","#bkDlAll","#bkDelSel"].forEach(i=>$(i).disabled=!n);
  $("#bkBar").hidden=!bkData.length;
}
$o("#bkList").addEventListener("change",e=>{if(!e.target.classList.contains("bksel"))return;e.target.checked?selBk.add(e.target.value):selBk.delete(e.target.value);updBk()});
$o("#bkAll").onchange=e=>{bkVisible().filter(d=>d.count>0).forEach(d=>e.target.checked?selBk.add(d.name):selBk.delete(d.name));renderBackups()};
async function dlZip(all){
  const names=[...selBk].filter(name=>bkData.some(d=>d.name===name&&d.count>0));
  if(!names.length)return toast("Tick one or more devices that have saved backups, then download again.",{type:"warning",title:"No backups selected"});
  const button=all?$("#bkDlAll"):$("#bkDlSel");
  const oldLabel=button.textContent;button.disabled=true;button.textContent="Preparing ZIP…";
  try{
    const r=await fetch("/api/backups/download",{method:"POST",headers:headers(true),body:JSON.stringify({names,all})});
    if(r.status===401){location.href="/login";return}
    if(!r.ok){let m="";try{m=(await r.json()).error}catch(e){}throw new Error(displayError(m,"Download failed. Please try again."))}
    const blob=await r.blob();
    if(!blob.size)throw new Error("The server returned an empty ZIP. Check that the selected devices have saved backups.");
    const cd=r.headers.get("content-disposition")||"";
    const m=cd.match(/filename\*=UTF-8''([^;]+)|filename="?([^";]+)/i);
    const filename=m?decodeURIComponent(m[1]||m[2]):(all?"Selected_All_Backups.zip":"Selected_Latest_Backups.zip");
    const url=URL.createObjectURL(blob),a=document.createElement("a");
    a.href=url;a.download=filename;a.style.display="none";document.body.append(a);a.click();a.remove();
    setTimeout(()=>URL.revokeObjectURL(url),15000);
    toast(`ZIP ready: ${filename}`);
  }catch(e){toast(e&&e.message||"The download failed. Please try again.",{type:"error"});console.error("ZIP download failed",e)}
  finally{button.disabled=false;button.textContent=oldLabel;updBk()}
}
$o("#bkDlSel").onclick=()=>dlZip(false);
$o("#bkDlAll").onclick=()=>dlZip(true);
$o("#bkDelSel").onclick=async()=>{
  const names=[...selBk].filter(name=>bkData.some(d=>d.name===name&&d.count>0));
  if(!names.length)return;
  let r;
  if(await confirmAction({title:`Delete backups of ${names.length} device${names.length===1?"":"s"}?`,message:"Every saved version of the selected devices will be removed from disk. This cannot be undone.",detail:names.length>6?names.slice(0,6).join(", ")+` and ${names.length-6} more`:names.join(", "),confirm:"Delete backups",run:async()=>{r=await api("/api/backups/delete",J("POST",{names}))}})){selBk.clear();toast(`${r.deleted} backup file${r.deleted===1?"":"s"} deleted`);sfx.play("del");loadBackups()}
};
$o("#delBk").onclick=async()=>{let r;if(await confirmAction({title:"Delete ALL backup files?",message:"Every backup of every device will be removed from disk. This cannot be undone.",confirm:"Delete everything",typed:"DELETE",run:async()=>{r=await api("/api/backups/delete-all",{method:"POST"})}})){selBk.clear();toast(`${r.deleted} backup file${r.deleted===1?"":"s"} deleted`);sfx.play("del");loadBackups()}};
/* ---- device page (/devices/<id>, presentation/templates/devices/detail.html): ONE device's backups ----
   Shows: summary cards, then one card like the Backups page (latest version blinking, "Compare with previous",
   dated folder tree, older versions). The page is opened with openDevice(id) (helpers.js). */
/* bytes -> "47.1 KB" / "3.2 MB" / "1.4 GB" */
function dpBytes(n){const u=["B","KB","MB","GB"];let i=0;while(n>=1024&&i<u.length-1){n/=1024;i++}return (i?n.toFixed(1):n)+" "+u[i]}
/* Device backups arrive newest first. Use saved files only, skipping dates with no new configuration. */
function deviceCompareControls(folder,files){
  const [latest,previous]=files;
  const action=previous?`${bkAttr("diff",folder,latest.file)} data-p="${esc(previous.file)}"`:
    'disabled aria-describedby="dpCompareHint"';
  return `<span class="dp-compare op">
    ${previous?"":'<span id="dpCompareHint">Requires 2 saved versions</span>'}
    <button class="b" type="button" id="dpCompare" ${action}>
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <path d="M3 7h17l-4-4m5 14H4l4 4"/>
      </svg>Compare with previous
    </button>
    ${files.length>2?`<button class="b" type="button" id="dpChooseVersions" aria-label="Choose two versions to compare" title="Choose two versions to compare" aria-controls="dpCompareForm" aria-expanded="false">
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg>
    </button>`:""}
  </span>`;
}
function initDeviceComparison(folder,files){
  const toggle=$("#dpChooseVersions");
  if(!toggle)return;
  const form=$("#dpCompareForm"),newer=$("#dpNewer"),older=$("#dpOlder");
  const option=(file,index)=>{
    const label=fmtBdDateTime(file.time,true)||file.name||file.file;
    const opt=new Option(`${index===0?"Latest · ":""}${label} · v${files.length-index}`,String(index));
    opt.title=file.file;
    return opt;
  };
  function updateOlder(){
    const start=Number(newer.value)+1;
    older.replaceChildren(...files.slice(start).map((file,i)=>option(file,start+i)));
  }
  toggle.onclick=()=>{
    if(!newer.length){
      newer.replaceChildren(...files.slice(0,-1).map(option));
      updateOlder();
    }
    form.hidden=!form.hidden;
    toggle.setAttribute("aria-expanded",String(!form.hidden));
    if(!form.hidden)newer.focus();
  };
  newer.onchange=updateOlder;
  form.onkeydown=e=>{
    if(e.key==="Escape"){toggle.click();toggle.focus()}
  };
  form.onsubmit=e=>{
    e.preventDefault();
    if(Number(older.value)>Number(newer.value))diffFile(folder,files[older.value].file,files[newer.value].file);
  };
}
async function loadDevicePage(id){
  devPageId=id;
  window._dpHasBackups=false;
  $("#dpTitle").textContent="Loading…";$("#dpSub").textContent="";
  $("#dpKpis").innerHTML="";$("#dpGroup").innerHTML="";
  $("#dpDelAll").hidden=true;
  $("#dpBackupToggle").hidden=true;$("#dpBackupPaused").hidden=true;
  const cntEl=$("#dpTabBackupsCnt");if(cntEl){cntEl.hidden=true;cntEl.textContent=""}
  if(typeof initDeviceTabs==="function")initDeviceTabs();
  try{
    const d=await api("/api/devices/"+id).catch(err=>{
      if(err.status===404)return null;
      throw err;
    });
    if(devPageId!==id)return;
    if(!d){toastNextPage("That device is no longer in the inventory; it may have been deleted.",{type:"warning",title:"Device not found"});showTab("devices");return}
    $("#dpTitle").textContent=d.name||d.ip;
    const paused=d.backup_enabled===false, toggle=$("#dpBackupToggle");
    toggle.hidden=false;toggle.disabled=false;toggle.textContent=paused?"Resume backups":"Pause backups";
    $("#dpBackupPaused").hidden=!paused;
    toggle.onclick=async()=>{
      toggle.disabled=true;
      try{
        const saved=await confirmBackupToggle({...d,id},paused);
        if(!saved)return;
        if(saved.job&&saved.backup==="started")trackJob(saved.job);
        const notice=paused?(saved.backup==="failed"?"Backups enabled; could not start the first collection.":"Configuration backups resumed."):"Configuration backups paused. SNMP is unchanged; an already-running SSH collection may finish.";
        toast(notice,{type:saved.backup==="failed"?"warning":"success"});loadDevices();
        if(devPageId===id)await loadDevicePage(id);
      }catch(e){toast(e.message,{type:"error"})}finally{toggle.disabled=false}
    };
    $("#dpSub").textContent=`${d.ip} · ${vInfo(d.device_type).label||d.device_type}`;
    { const lg=$("#dpLogo"); const grp=vInfo(d.device_type).group||d.device_type; lg.className="brand-logo v-"+slug(grp); lg.title=grp; lg.innerHTML=brandMark(d.device_type); }
    if(typeof loadDeviceSnmp==="function")loadDeviceSnmp(id);
    const tree=await api("/api/backup-tree/"+id),folder=tree.device;
    const files=folder?await api("/api/backups/"+E(folder)):[];      /* newest first */
    if(devPageId!==id)return;
    const latest=files[0];
    window._dpHasBackups=files.length>0;
    if(cntEl){cntEl.textContent=fmtNum(files.length);cntEl.hidden=!files.length}
    $("#dpKpis").innerHTML=
      `<div class="kpi ki-archive"><small>Saved versions</small><strong>${files.length}</strong></div>`+
      `<div class="kpi ki-clock"><small>Latest backup</small><strong class="sm2">${latest?esc(fmtBdDateTime(latest.time)):"Never"}</strong></div>`+
      `<div class="kpi ki-disk"><small>Total backup size</small><strong>${files.length?dpBytes(files.reduce((n,f)=>n+(f.size||0),0)):"-"}</strong></div>`+
      `<div class="kpi ki-check"><small>Backup status</small><strong class="sm2">${paused?'<span class="pill">Paused</span>':pill(d.last_status)}</strong></div>`;

    /* --- this device only, laid out exactly like a device card in the Backups tab:
           header, latest version, dated folder tree, then "Show older versions" --- */
    const onSnmpTab=document.getElementById("dpTabBackups")?.hidden;
    $("#dpDelAll").hidden=!files.length||!!onSnmpTab;$("#dpDelAll").dataset.a="delall";$("#dpDelAll").dataset.d=folder;$("#dpDelAll").dataset.f="";
    const older=files.length-1;
    let latestRow=files.length?bkRow(folder,latest,"",true):`<div class="row"><span class="t">No configuration backup saved yet.</span></div>`;
    if(latest&&isUnread(latest.file)){latestRow=latestRow.replace('class="row"','class="row latest-blink"').replace('<span class="tag">','<span class="tag blink-tag">')}
    $("#dpGroup").innerHTML=`<div class="group"><h3><span class="tree-open tree-open-lbl">${FOLDER_IC}${esc(folder||d.name||d.ip)}</span><span>${files.length} saved version${files.length===1?"":"s"}${latest?` &middot; last backup ${esc(fmtBdDateTime(latest.time))}`:""}</span>${deviceCompareControls(folder,files)}</h3>`+
      (files.length>2?`<form class="op" id="dpCompareForm" aria-label="Compare saved backups" hidden>
        <label>Newer version<select id="dpNewer"></select></label>
        <label>Older version<select id="dpOlder"></select></label>
        <button class="b p" type="submit">Compare versions</button>
      </form>`:"")+
      latestRow+`<div class="older"></div><div class="device-tree" id="dpTree"></div>`+
      (older>0?`<div class="row"><button class="link" ${bkAttr("more",folder,"")} data-n="${older}">Show older versions (${older})</button></div>`:"")+`</div>`;
    initDeviceComparison(folder,files);
    await renderDeviceTree(tree,$("#dpTree"));
    /* every year/month folder starts CLOSED and stays closed until the user opens it */
    const tbox=$("#dpTree");tbox.querySelectorAll("details").forEach(x=>x.open=false);
  }catch(err){
    if(err.status===403){$("#dpGroup").innerHTML='<div class="empty"><b>Access denied</b>Your account cannot open this backup. Ask an administrator to check your access.</div>';return}
    $("#dpGroup").innerHTML=errorState("Could not load this device's backups",err);
  }
}
$o("#dpBack").onclick=()=>showTab("devices");
$o("#devpage").addEventListener("click",e=>{if(e.target.closest("button[data-a]"))bkClick(e)});

/* ---- backup viewer pop-up (#vdlg): shows a config or a comparison, with Copy, Download and line wrap ---- */
const vdlg=$("#vdlg");let vRaw="",vName="backup.txt",vMetaSuffix="",vDownloadUrl="",vSeq=0;
function shortBackupLabel(path){
  const file=String(path||"").split("/").pop();
  const m=file.match(/(\d{4})(\d{2})(\d{2})_(\d{2})(\d{2})(\d{2})/);
  if(!m)return file;
  const dt=new Date(Date.UTC(+m[1],+m[2]-1,+m[3]));
  const day=dt.toLocaleDateString("en-GB",{timeZone:"UTC",day:"2-digit",month:"short"});
  const h=+m[4],ampm=h>=12?"PM":"AM",h12=h%12||12;
  return `${day}, ${String(h12).padStart(2,"0")}:${m[5]} ${ampm}`;
}
function openViewer(title,meta,fullTitle=""){const seq=++vSeq;vRaw="";vDownloadUrl="";vName=fullTitle||title;vMetaSuffix="";$("#vTitle").textContent=title;$("#vTitle").title=fullTitle||title;$("#vMeta").textContent=meta||"";$("#vBody").textContent="Loading…";["#vCopy","#vDl"].forEach(i=>$(i).disabled=true);if(!vdlg.open)vdlg.showModal();$("#vBody").scrollTop=0;return seq}
function fillViewer(text,html,line){vRaw=text;const pre=$("#vBody");
  const lines=text?text.split("\n"):[];if(text.endsWith("\n"))lines.pop();
  if(html)pre.innerHTML=html;
  else {
    const frag=document.createDocumentFragment();
    lines.forEach((raw,i)=>{const el=document.createElement("span");el.className="v-file-line";el.dataset.line=String(i+1);el.textContent=raw||" ";frag.append(el)});
    pre.replaceChildren(frag);
  }
  pre.scrollTop=0;
  const n=lines.length;$("#vMeta").textContent=`${n.toLocaleString()} lines - ${(new Blob([text]).size/1024).toFixed(1)} KB${vMetaSuffix?" · "+vMetaSuffix:""}`;["#vCopy","#vDl"].forEach(i=>$(i).disabled=!text)}
function viewerError(m){const pre=$("#vBody");pre.textContent=m;$("#vMeta").textContent="Could not load the backup"}
$("#vClose").onclick=()=>vdlg.close();
vdlg.addEventListener("close",()=>{vSeq++;vRaw="";vDownloadUrl="";$("#vBody").textContent=""});
vdlg.addEventListener("click",e=>{if(e.target===vdlg)vdlg.close()});   /* click on the dark area */
$("#vWrap").onclick=e=>{const on=$("#vBody").classList.toggle("wrap");e.currentTarget.setAttribute("aria-pressed",on)};
$("#vCopy").onclick=async()=>{
  if(document.body.classList.contains("r-viewer"))return;
  let ok=false;
  try{await navigator.clipboard.writeText(vRaw);ok=true}catch(e){   /* the clipboard API needs HTTPS; plain http://server-ip needs this fallback */
    const t=document.createElement("textarea");t.value=vRaw;t.style.cssText="position:fixed;opacity:0";vdlg.append(t);t.select();try{ok=document.execCommand("copy")}catch(x){}t.remove()}
  toast(ok?"Copied to clipboard":"Copy failed. Select the text and press Ctrl+C.")};
$("#vDl").onclick=()=>{if(document.body.classList.contains("r-viewer"))return;const a=document.createElement("a");if(vDownloadUrl){a.href=vDownloadUrl;document.body.append(a);a.click();a.remove();return}a.href=URL.createObjectURL(new Blob([vRaw],{type:"text/plain"}));a.download=vName.endsWith(".txt")?vName:vName.replace(/[\\/:*?"<>|]+/g,"_")+".txt";document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(a.href),4000)};
window.viewFile=async(d,f,line=null,key=null)=>{
  const seq=openViewer(f,d);
  const url=`/api/backups/${E(d)}/${f.split("/").map(E).join("/")}`;
  const jump=Number.isSafeInteger(line)&&line>0;
  const requestUrl=jump&&key?`${url}?line=${line}&line_key=${E(key)}`:url;
  try{
    const t=await api(requestUrl);
    if(seq===vSeq){
      vDownloadUrl=url+"?download=1";
      if(jump)vMetaSuffix="Line "+line;
      fillViewer(t);
      if(jump){
        const target=$("#vBody").querySelector(`[data-line="${line}"]`);
        if(target){target.classList.add("v-line-target");target.scrollIntoView({block:"center"});$("#vBody").focus({preventScroll:true})}
        else toast("The requested line is no longer present",{type:"error"});
      }
    }
  }catch(e){if(seq===vSeq)viewerError(e.message)}
};
window.diffFile=async(d,a,b)=>{
  const seq=openViewer(`${d} · ${shortBackupLabel(a)} → ${shortBackupLabel(b)}`,d,`${a}  to  ${b}`);
  vMetaSuffix=`${a.split("/").pop()} → ${b.split("/").pop()}`;
  try{
    const t=await api(`/api/diff/${E(d)}?a=${E(a)}&b=${E(b)}`),L=t.split("\n");
    if(seq!==vSeq)return;
    /* the first two lines are the file headers; after that "+" = added, "-" = removed (so a removed line that starts with "--" is still shown correctly) */
    fillViewer(t,L.map((l,i)=>`<span class="l ${i<2&&L[0].startsWith("---")?"h":l.startsWith("@@")?"k":l[0]==="+"?"a":l[0]==="-"?"r":""}">${esc(l)||" "}</span>`).join(""));
  }catch(e){if(seq===vSeq)viewerError(e.message)}
};
