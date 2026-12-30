/* Hybrid search of current address/route evidence and dated backup route configuration. */
const loadIpSearch=(()=>{
  const ipSearchForm=$("#ipSearchForm");
  const input=$("#ipSearchQ"), panel=$("#ipSuggestPanel"), list=$("#ipSuggestions");
  const suggestionStatus=$("#ipSuggestStatus");
  const search=payload=>api("/api/snmp/ip-search",J("POST",{...payload,include_config:true}));
  let state=null, seq=0, busy=false, size=10, kind="all", sortDir=1;
  const out=$("#ipSearchOut"), go=$("#ipSearchGo"), clear=$("#ipSearchClear");
  const num=n=>Number(n||0).toLocaleString();
  function renderResults(r){
    const c=r.coverage;
    const status={up:["Up","up"],down:["Down","down"],"admin-down":["Admin Down","admin"],stale:["Stale","unknown"]};
    const stamp=new Intl.DateTimeFormat("en-GB",{timeZone:"Asia/Dhaka",day:"numeric",month:"short",year:"numeric",hour:"2-digit",minute:"2-digit"});
    const rows=r.rows.map(m=>{
      const reported=m.address_status;
      const [label,tone]=status[m.state]||["Unknown","unknown"];
      const addressNote={duplicate:"Duplicate address",deprecated:"Deprecated address",tentative:"Tentative address",invalid:"Invalid address",inaccessible:"Inaccessible address",optimistic:"Optimistic address"}[reported];
      const showAddressNote=addressNote&&!(reported==="inaccessible"&&["down","admin-down"].includes(m.state));
      const backup=m.state==="backup";
      const d=m.details||{};
      const when=t=>stamp.format(new Date(t))+" BDT";
      const isInterface=m.kind==="interface"||!m.kind;
      const statusCell=backup||!isInterface?'<span class="ip-na">N/A</span>':
        `<span class="sd-badge ${tone}">${label}</span>`;
      const source=backup?"Backup":m.polled_at?"SNMP":m.stale_at?"SNMP (stale)":"";
      const captured=backup?m.backup_at:m.polled_at||m.stale_at;
      const location=source?`<b>${source}</b>${captured?`<small>${when(captured)}</small>`:""}`:"—";
      const address=m.address+(d.wildcard?" wildcard "+d.wildcard:d.last?" – "+d.last:m.prefix_length==null?"":"/"+m.prefix_length);
      const isRoute=m.kind==="route"||m.protocol==="BGP";
      const type=m.protocol==="BGP"?(backup?"BGP Prefix":"BGP route"):m.kind==="route"?(m.protocol||"")+" route":m.protocol;
      const info=[d.name,d.rule?"Rule "+d.rule:"",d.action,d.role,d.object,d.local_as?"Local AS "+d.local_as:"",
                  d.remote_as?"Peer AS "+d.remote_as:"",d.family].filter(Boolean).join(" · ");
      const reference=isInterface||m.kind==="configured"?`<span class="m ip-interface-name">${esc(m.interface||"—")}</span>`:
        `<span class="ip-result-type route-type">${esc(type||"Route")}</span>${m.outgoing_interface?`<small>Out: <span class="m">${esc(m.outgoing_interface)}</span></small>`:""}${m.next_hop?`<small>Next hop: <span class="m">${esc(m.next_hop)}</span></small>`:""}`;
      const detail=d.line?`<details class="ip-config"><summary>Configuration</summary><code><mark>${esc(d.line)}</mark></code></details>`:"";
      const context=m.context?.trim();
      const relation=[isRoute?"Destination subnet":"",m.relation].filter(Boolean).join(" · ");
      return `<tr>
        <td><a class="sd-link" href="/devices/${m.device_id}" title="${esc(m.device_ip)}">${esc(m.device)}</a>${m.vendor?`<small>${esc(m.vendor)}</small>`:""}</td>
        <td data-label="Interface / Protocol">${reference}${info?`<small>${esc(info)}</small>`:""}</td>
        <td class="m" data-label="IP / Subnet">${esc(address)}${relation?`<small class="ip-address-role">${esc(relation)}</small>`:""}${context?`<small>Context · ${esc(context)}</small>`:""}${showAddressNote?`<small>${addressNote}</small>`:""}</td>
        <td>${esc(m.description||"—")}${m.snmp_description&&m.snmp_description!==m.description?`<small>SNMP · ${esc(m.snmp_description)}</small>`:""}${detail}</td>
        <td data-label="Status" class="ip-port-status">${statusCell}</td>
        <td data-label="Location" class="ip-location">${location}</td>
      </tr>`;
    }).join("");
    const broadOnly=kind==="all"&&(r.counts?.default||r.counts?.broad);
    const empty=broadOnly?"No address-specific evidence. Inspect Default routes or Broad policies where available. This does not establish that an IP is free.":"No matching evidence in the available readings. This does not establish that an IP is free.";
    const counts=r.counts||{all:r.count,interface:r.count,route:0,bgp:0};
    const tabs=`<div class="sd-filters ip-kind-filters" role="group" aria-label="Result type">${Object.entries({all:"All",interface:"SNMP interfaces",...(counts.configured||kind==="configured"?{configured:"Backup interfaces"}:{}),route:"Route",bgp:"BGP",reference:"References",...(counts.default?{default:"Default routes"}:{}),...(counts.broad?{broad:"Broad policies"}:{})}).map(([key,name])=>`<button type="button" class="b" data-ip-kind="${key}" aria-pressed="${kind===key}">${name} ${num(counts[key])}</button>`).join("")}</div>`;
    const pager=pagerBar("ipSearch",{page:r.page,pages:r.pages,total:r.count,size:r.size},{sizes:[10,20,50,100]})
      .replace('class="pager"','class="pager ip-results-pager" tabindex="-1"')
      .replace('aria-label="Rows per page"','data-ip-size aria-label="Rows per page"')
      .replace('data-pg="'+(r.page-1)+'"','data-ip-page="'+(r.page-1)+'" data-ip-nav="prev"')
      .replace('data-pg="'+(r.page+1)+'"','data-ip-page="'+(r.page+1)+'" data-ip-nav="next"');
    out.innerHTML=`<section class="snmp-results" aria-label="IP search results">
      <header><div><h2>Search results</h2><span>${num(r.count)} ${kind==="broad"?"policy references":"matching results"} · ${num(r.devices)} router${r.devices===1?"":"s"}</span></div></header>
      <div class="ip-results-toolbar">${tabs}<button type="button" class="b ip-mobile-sort" data-ip-sort aria-label="Change IP sort direction">IP ${sortDir===1?"↑ Ascending":"↓ Descending"}</button></div>
      ${counts.configured&&(kind==="all"||kind==="configured")?'<p class="ip-search-note">Backup interfaces show configured addresses at the backup date. Check SNMP for current assignments.</p>':""}
      ${kind==="broad"?'<p class="ip-search-note">Whole-address-space references are shown for inspection only. They do not establish address ownership or effective policy action.</p>':""}
      ${rows?`<div class="snmp-result-table"><table aria-label="Matching IP and route evidence"><thead><tr>
      <th>Router Name</th><th>Interface / Protocol</th>${sortHeading({k:"address",dir:sortDir},"address","IP / Subnet")}<th>Description</th><th>Status</th><th>Location</th></tr></thead><tbody>${rows}</tbody></table></div>${pager}`:`<p class="sd-empty">${empty}</p>`}
      <p class="ip-search-note">${num(c.devices)} of ${num(c.total)} devices with IP readings · ${num(c.route_devices)} with recent route readings · ${num(c.backup_route_devices)} with indexed backup routes${c.route_missing!=null?` · ${num(c.route_missing)} without route evidence`:""}${c.route_limited?` · ${num(c.route_limited)} large tables need a separate collector`:""}. ${num(c.indexed)} indexed backups · ${num(c.unsupported)} unreadable or unrecognized. Only installed routes have routing-table evidence.</p>
    </section>`;
  }
  function resetSearch(){
    closeSuggestions();seq++;busy=false;kind="all";sortDir=1;go.disabled=false;go.textContent="Search";state=null;
    out.innerHTML="";out.removeAttribute("aria-busy");input.removeAttribute("aria-invalid");
    input.value="";
    clear.hidden=true;

    input.focus();
  }
  const ipValidationMessage="Enter a valid IP address, subnet or partial IP";
  function invalidIPInput(message=ipValidationMessage){
    state=null;clear.hidden=false;
    out.innerHTML=`<p class="ip-search-note actionable" role="alert">${esc(message)}</p>`;
    input.setAttribute("aria-invalid","true");
  }
  async function requestIP(page=1, focusSelector=null){
    if(busy)return;
    const paging=Boolean(focusSelector);
    const q=paging && state ? state.query : input.value.trim();
    if(!paging){kind="all";sortDir=1;}
    if(!q || !/^[0-9a-f:./]+$/i.test(q)){

      invalidIPInput();
      return;
    }
    const id=++seq;
    busy=true;
    go.disabled=true;
    clear.hidden=false;

    input.removeAttribute("aria-invalid");
    out.setAttribute("aria-busy","true");
    if(paging){
      out.querySelectorAll("button,select").forEach(el=>el.disabled=true);
    }else{
      state=null;
      go.textContent="Searching…";
      out.innerHTML='<div class="loading-block" role="status"><span class="spin"></span>Searching readings and indexed backups…</div>';
    }
    try{
      const next=await search({q,page,size,kind,direction:sortDir===1?"asc":"desc"});
      if(id!==seq)return;
      state=next;
      if(next.direction)sortDir=next.direction==="desc"?-1:1;
      renderResults(next);

      if(paging){
        const target=out.querySelector(focusSelector);
        const focus=target&&!target.disabled ? target : out.querySelector(".ip-results-pager");
        focus?.focus({preventScroll:true});
      }
    }catch(err){
      if(id!==seq)return;
      if(paging){
        size=state.size;
        kind=state.kind||"all";
        sortDir=state.direction==="desc"?-1:1;
        renderResults(state);
        out.insertAdjacentHTML("afterbegin",`<p class="ip-search-note actionable" role="alert">${esc(err.message)}</p>`);
      }else if(err.status===400){

        invalidIPInput(err.message||ipValidationMessage);
      }else{
        out.innerHTML=errorState("Could not search IP addresses",err);

      }
    }finally{
      if(id===seq){
        busy=false;
        go.disabled=false;
        go.textContent="Search";
        out.removeAttribute("aria-busy");
      }
    }
  }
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
  function suggestIPs(){
    closeSuggestions();const q=input.value.trim();if(q===state?.query||!plausibleSuggestion(q))return;
    const id=suggestSeq;
    suggestTimer=setTimeout(async()=>{
      try{
        const r=await search({q,suggest:true});
        if(id!==suggestSeq||input.value.trim()!==q||document.activeElement!==input)return;
        suggestItems=Array.isArray(r.ips)?r.ips.slice(0,15):[];
        list.innerHTML=suggestItems.map((ip,i)=>`<li role="option" aria-selected="false" id="ipSuggest-${i}" data-suggest="${i}">${esc(ip)}</li>`).join("");
        if(!suggestItems.length)return;
        suggestionStatus.textContent="Recorded IPs and prefixes";
        panel.hidden=false;input.setAttribute("aria-expanded","true");
      }catch(_){if(id===suggestSeq)closeSuggestions()}
    },350);
  }
  input.addEventListener("input",()=>{
    input.removeAttribute("aria-invalid");
    suggestIPs();
  });
  input.addEventListener("focus",suggestIPs);
  input.addEventListener("keydown",e=>{
    if(e.key==="Escape"){closeSuggestions();return}
    if(panel.hidden||!suggestItems.length)return;
    if(e.key==="ArrowDown"||e.key==="ArrowUp"){e.preventDefault();setActive(e.key==="ArrowDown"?Math.min(suggestItems.length-1,suggestActive+1):Math.max(0,suggestActive-1));}
    else if(e.key==="Enter"&&suggestActive>=0){e.preventDefault();chooseSuggestion(suggestActive)}
  });
  list.addEventListener("mousedown",e=>e.preventDefault());
  list.addEventListener("click",e=>{const item=e.target.closest("[data-suggest]");if(item)chooseSuggestion(Number(item.dataset.suggest))});
  input.addEventListener("blur",closeSuggestions);
  ipSearchForm.addEventListener("submit",event=>{
    event.preventDefault();
    closeSuggestions();
    requestIP();
  });
  clear.onclick=resetSearch;
  out.addEventListener("click",event=>{
    const sortButton=event.target.closest('[data-sort="address"],[data-ip-sort]');
    if(sortButton&&state&&!busy){sortDir=-sortDir;requestIP(1,sortButton.hasAttribute("data-ip-sort")?"[data-ip-sort]":'[data-sort="address"] .th-sort');return;}
    const typeButton=event.target.closest("[data-ip-kind]");
    if(typeButton&&state&&!busy){kind=typeButton.dataset.ipKind;requestIP(1,`[data-ip-kind="${kind}"]`);return;}
    const button=event.target.closest("[data-ip-page]");
    if(button && state && !busy){
      requestIP(Number(button.dataset.ipPage),`[data-ip-nav="${button.dataset.ipNav}"]`);
    }
  });
  out.addEventListener("change",event=>{
    if(!event.target.matches("[data-ip-size]") || !state || busy)return;
    size=Number(event.target.value);
    const firstRow=(state.page-1)*state.size;
    requestIP(Math.floor(firstRow/size)+1,"[data-ip-size]");
  });
  return ()=>loadIpDuplicates();
})();
