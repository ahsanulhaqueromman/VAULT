/* IP & Subnet Search uses only recent device address readings. */
const loadIpSearch=(()=>{
  const ipSearchForm=$("#ipSearchForm"), dupPanel=$("#snmpDuplicates");
  const input=$("#ipSearchQ"), panel=$("#ipSuggestPanel"), list=$("#ipSuggestions");
  const suggestionStatus=$("#ipSuggestStatus");
  const search=payload=>api("/api/snmp/ip-search",J("POST",payload));
  let state=null, seq=0, busy=false, size=10;
  const out=$("#ipSearchOut"), go=$("#ipSearchGo"), clear=$("#ipSearchClear");
  const num=n=>Number(n||0).toLocaleString();
  function renderResults(r){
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
    const empty=c.devices?"No assigned IPs matched the available device readings.":"No recent IP addresses. Refresh the device inventory or enable periodic polling.";
    const pager=r.pages>1||r.count>10?`<div class="ip-search-pager" tabindex="-1">
      <span>Page ${num(r.page)} of ${num(r.pages)} · ${num(r.count)} addresses</span><span class="sp"></span>
      <label>Rows <select data-ip-size aria-label="Rows per page">${[10,50,100].map(n=>`<option${r.size===n?" selected":""}>${n}</option>`).join("")}</select></label>
      <button class="b" type="button" data-ip-page="${r.page-1}" data-ip-nav="prev" ${r.page===1?"disabled":""}>Previous</button>
      <button class="b" type="button" data-ip-page="${r.page+1}" data-ip-nav="next" ${r.page>=r.pages?"disabled":""}>Next</button></div>`:"";
    out.innerHTML=`<section class="snmp-results" aria-label="IP search results">
      <header><div><h2>Search results</h2><span>${num(r.interfaces)} matching interface${r.interfaces===1?"":"s"} · ${num(r.devices)} router${r.devices===1?"":"s"}</span></div>
      <span>Last saved port status · Up first</span></header>
      ${rows?`<div class="snmp-result-table"><table aria-label="Matching interfaces"><thead><tr>
      <th>Router Name</th><th>Interface</th><th>IP</th><th>Description</th><th>Up / Down</th></tr></thead><tbody>${rows}</tbody></table></div>${pager}`:`<p class="sd-empty">${empty}</p>`}
      <p class="ip-search-note">${num(c.devices)} of ${num(c.total)} devices with usable IPs · Last ${r.minutes} min · Prefix shown when reported.</p>
    </section>`;
  }
  function resetSearch(){
    closeSuggestions();seq++;busy=false;go.disabled=false;go.textContent="Search";state=null;
    out.innerHTML="";out.removeAttribute("aria-busy");input.removeAttribute("aria-invalid");
    input.value="";
    clear.hidden=true;
    if(dupPanel.hidden){dupPanel.hidden=false;loadIpDuplicates()}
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
    const q=paging ? state.query : input.value.trim();
    if(!q || !/^[0-9a-f:./]+$/i.test(q)){
      invalidIPInput();
      return;
    }
    const id=++seq;
    busy=true;
    go.disabled=true;
    clear.hidden=false;
    dupPanel.hidden=true;
    input.removeAttribute("aria-invalid");
    out.setAttribute("aria-busy","true");
    if(paging){
      out.querySelectorAll("button,select").forEach(el=>el.disabled=true);
    }else{
      state=null;
      go.textContent="Searching…";
      out.innerHTML='<div class="loading-block" role="status"><span class="spin"></span>Searching device readings…</div>';
    }
    try{
      const next=await search({q,page,size});
      if(id!==seq)return;
      state=next;
      renderResults(next);
      if(paging){
        const target=out.querySelector(focusSelector);
        const focus=target&&!target.disabled ? target : out.querySelector(".ip-search-pager");
        focus?.focus({preventScroll:true});
      }
    }catch(err){
      if(id!==seq)return;
      if(paging){
        size=state.size;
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
    closeSuggestions();const q=input.value.trim();if(!plausibleSuggestion(q))return;
    const id=suggestSeq;
    suggestTimer=setTimeout(async()=>{
      try{
        const r=await search({q,suggest:true});
        if(id!==suggestSeq||input.value.trim()!==q||document.activeElement!==input)return;
        suggestItems=Array.isArray(r.ips)?r.ips.slice(0,15):[];
        list.innerHTML=suggestItems.map((ip,i)=>`<li role="option" aria-selected="false" id="ipSuggest-${i}" data-suggest="${i}">${esc(ip)}</li>`).join("");
        if(!suggestItems.length)return;
        suggestionStatus.textContent="Recent IP addresses";
        panel.hidden=false;input.setAttribute("aria-expanded","true");
      }catch(_){if(id===suggestSeq)closeSuggestions()}
    },250);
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
  return ()=>dupPanel.hidden ? requestIP() : loadIpDuplicates();
})();
