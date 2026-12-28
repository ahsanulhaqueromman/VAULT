/* Device operations shared by the inventory, global search and dashboard. */
const deviceTools=(()=>{
  const watch=$("#deviceWatch"), dialog=$("#maintDialog"), finder=$("#portsDialog");
  const formatTime=value=>esc(fmtBdDateTime(value));
  const error=e=>toast(e.message,{type:"error"});
  let deviceId,watchRequest=0,portRequest=0;
  [dialog,finder].forEach(d=>d.querySelectorAll("[data-close]").forEach(b=>b.onclick=()=>d.close()));

  async function refresh(){
    if(!watch)return;
    const request=++watchRequest;
    try{
      const {pins=[],maintenance=[],replacements=[]}=await api("/api/device-tools");
      if(request!==watchRequest)return;
      const cards=pins.map(d=>`<div class="watch-item">
        <a href="/devices/${d.id}"><b><span class="pin-mark">&#9733;</span> ${esc(d.name||d.ip)}</b>
          <small>${esc(d.ip)} &middot; ${d.last_run?formatTime(d.last_run):"No backup yet"}</small></a>
        ${d.backup_enabled===false?'<span class="pill">Paused</span>':pill(d.last_status)}<button class="link" data-unpin="${d.id}" aria-label="Unpin ${esc(d.name||d.ip)}">Unpin</button></div>`).join("");
      const work=maintenance.map(d=>`<div class="watch-item">
        <a href="/devices/${d.id}"><b>${esc(d.name||d.ip)}</b><small>Maintenance until ${formatTime(d.maintenance_until)}</small></a>
        <button class="link op" data-end="${d.id}">End now</button></div>`).join("");
      const alerts=replacements.map(r=>`<div class="watch-item replacement">
        <a href="/devices/${r.device_id}#snmp"><b>Serial changed &middot; ${esc(r.name||r.ip)} (${esc(r.ip)})</b>
        <small>${esc(r.previous)} &rarr; ${esc(r.current)} &middot; ${formatTime(r.at)}</small></a>
        <span>Backup ${esc(r.backup)}</span>
        <button class="link op" data-ack="${r.id}" data-device="${r.device_id}">Acknowledge</button></div>`).join("");
      setHTML("#deviceWatch",alerts+work+(cards?`<div class="watch-pins">${cards}</div>`:""));
      watch.hidden=!(alerts||work||cards);
    }catch(e){
      if(request===watchRequest){watch.hidden=false;watch.innerHTML=errorState("Device notices unavailable",e)}
    }
  }
  async function update(path,body,message){
    await api(path,J("POST",body));
    toast(message,{type:"success"});
    if(watch)await refresh();
    if(PAGE==="devices")await renderDevices();
  }
  function pin(id,enabled){
    return update(`/api/devices/${id}/pin`,{enabled},enabled?"Pinned to dashboard":"Unpinned").catch(error);
  }
  function maintenance(device){
    deviceId=device.id;
    const active=device.maintenance_until;
    $("#maintDevice").textContent=device.name||device.ip;
    const address=$("#maintAddress"), status=$("#maintStatus"), until=$("#maintUntil");
    address.textContent=device.ip||"";
    address.hidden=!(device.name&&device.ip);
    status.textContent=active?"Maintenance active":"Not in maintenance";
    status.classList.toggle("is-active",Boolean(active));
    until.textContent=active?"Current window ends "+fmtBdDateTime(active):"";
    until.hidden=!active;
    $("#endMaint").hidden=!active;
    $("#maintMinutes").value="60";
    $("#saveMaint").textContent=active?"Update duration":"Start maintenance";
    dialog.showModal();
  }
  function setMaintenance(id,minutes){
    return update(`/api/devices/${id}/maintenance`,{minutes},minutes?"Maintenance started":"Maintenance ended");
  }
  async function saveMaintenance(minutes){
    const id=deviceId;
    $("#saveMaint").disabled=$("#endMaint").disabled=true;
    try{
      await setMaintenance(id,minutes);
      if(deviceId===id)dialog.close();
    }catch(err){error(err)}finally{$("#saveMaint").disabled=$("#endMaint").disabled=false}
  }
  $("#maintForm").onsubmit=e=>{
    e.preventDefault();
    saveMaintenance(Number($("#maintMinutes").value));
  };
  $("#endMaint").onclick=()=>saveMaintenance(0);
  watch?.addEventListener("click",async e=>{
    const b=e.target.closest("button");if(!b)return;
    b.disabled=true;
    try{
      if(b.dataset.unpin)await pin(b.dataset.unpin,false);
      if(b.dataset.end)await setMaintenance(b.dataset.end,0);
      if(b.dataset.ack)await update(`/api/devices/${b.dataset.device}/replacement/${b.dataset.ack}/ack`,{},"Serial change acknowledged");
    }catch(err){error(err)}finally{b.disabled=false}
  });

  const term=$("#portTerm"), results=$("#portResults"), examples=$("#portExamples"), announcement=$("#portAnnouncement");
  function resetSearch(){
    portRequest++;
    term.setCustomValidity("");
    results.hidden=true;
    results.replaceChildren();
    examples.hidden=false;
    announcement.textContent="";
  }
  function ports(value=""){
    term.value=value.slice(0,120);
    resetSearch();
    finder.showModal();
    term.focus();
    if(term.value.trim().length>=2)search(term.value.trim(),0);
  }
  function portResult(r){
    const protocol=r.oper||"unknown",status=r.admin==="down"?"admin down":protocol;
    const tone=status==="up"?"ok":status==="down"?"bad":"idle";
    const rx=r.rx==null?"RX unavailable":`RX ${Number(r.rx).toFixed(2)} dBm${r.rx_at&&r.rx_at!==r.polled_at?" · measured "+formatTime(r.rx_at):""}`;
    return `<a class="port-result" href="/devices/${r.device_id}?port=${encodeURIComponent(r.name)}#snmp">
      <span class="port-identity"><b>${esc(r.device__name||r.device__ip)}</b><span>${esc(r.name)}</span></span>
      <span class="port-status ${tone}" title="Status / Protocol"><span class="sr-only">Status / Protocol </span>${esc(status)} / ${esc(protocol)}</span>
      <span class="port-desc">${esc(r.description||"No description")}</span>
      <span class="port-meta"><span>${esc(r.device__ip)}</span><span>Polled ${formatTime(r.polled_at)}</span><span>${rx}</span></span>
      <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m9 6 6 6-6 6"/></svg>
    </a>`;
  }
  async function search(q,offset){
    if(q.length<2){
      term.setCustomValidity("Enter at least 2 characters.");
      term.reportValidity();
      return;
    }
    const seq=++portRequest;
    examples.hidden=true;
    results.hidden=false;
    results.scrollTop=0;
    announcement.textContent="Searching ports…";
    results.innerHTML='<div class="port-message"><span class="spin" aria-hidden="true"></span>Searching ports…</div>';
    try{
      const data=await api("/api/ports?"+new URLSearchParams({q,offset}));
      if(seq!==portRequest)return;
      const n=data.rows.length;
      let count=n?`${n} matching port${n===1?"":"s"}`:"No matching ports";
      if(n&&(offset||data.more))count=n===1?`Result ${fmtNum(offset+1)}`:`Results ${fmtNum(offset+1)}–${fmtNum(offset+n)}`;
      const indexed=`${fmtNum(data.indexed)} of ${fmtNum(data.total)} device${data.total===1?"":"s"} indexed`;
      const hint=data.indexed<data.total?"Try another term. To include a missing device, open its live ports or run an inventory poll.":"Try a shorter port name, device name or IP address.";
      announcement.textContent=count+". "+indexed;
      results.innerHTML=`<div class="port-summary"><strong>${count}</strong><span>${indexed}</span></div>
        ${n?data.rows.map(portResult).join(""):`<div class="port-message">${hint}</div>`}
        ${offset||data.more?`<div class="port-pager">
          ${offset?'<button type="button" class="b" data-page="-1">Previous</button>':""}
          ${data.more?'<button type="button" class="b" data-page="1">Next</button>':""}</div>`:""}`;
      results.querySelectorAll("[data-page]").forEach(b=>b.onclick=()=>{
        term.focus({preventScroll:true});
        search(q,offset+Number(b.dataset.page)*50);
      });
    }catch(e){
      if(seq!==portRequest)return;
      announcement.textContent="Could not search ports.";
      results.innerHTML=`<div class="port-message"><strong>Could not search ports</strong>
        <span>${esc(displayError(e.message))}</span><button type="button" class="b">Try again</button></div>`;
      results.querySelector("button").onclick=()=>{term.focus();search(q,offset)};
    }
  }
  finder.onclose=resetSearch;
  term.addEventListener("input",resetSearch);
  examples.addEventListener("click",e=>{
    const example=e.target.closest("button");
    if(!example)return;
    term.value=example.textContent;
    term.focus();
    search(term.value,0);
  });
  $("#portSearch").onsubmit=e=>{e.preventDefault();search(term.value.trim(),0)};
  $("#findPorts")?.addEventListener("click",()=>ports($("#q").value));
  return {refresh,pin,ports,maintenance};
})();
