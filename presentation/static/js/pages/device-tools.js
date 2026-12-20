/* Device operations shared by the inventory, global search and dashboard. */
const deviceTools=(()=>{
  const watch=$("#deviceWatch"), dialog=$("#maintDialog"), finder=$("#portsDialog");
  const formatTime=value=>esc(fmtBdDateTime(value));
  const error=e=>toast(e.message,{type:"error"});
  let deviceId,watchRequest=0,portRequest=0;
  [dialog,finder].forEach(d=>d.querySelector("[data-close]").onclick=()=>d.close());

  async function refresh(){
    if(!watch)return;
    const request=++watchRequest;
    try{
      const {pins=[],maintenance=[],replacements=[]}=await api("/api/device-tools");
      if(request!==watchRequest)return;
      const cards=pins.map(d=>`<div class="watch-item">
        <a href="/devices/${d.id}"><b><span class="pin-mark">&#9733;</span> ${esc(d.name||d.ip)}</b>
          <small>${esc(d.ip)} &middot; ${d.last_run?formatTime(d.last_run):"No backup yet"}</small></a>
        ${pill(d.last_status)}<button class="link" data-unpin="${d.id}" aria-label="Unpin ${esc(d.name||d.ip)}">Unpin</button></div>`).join("");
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
    $("#maintDevice").textContent=(device.name||device.ip)+(active?" until "+fmtBdDateTime(active):"");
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

  const term=$("#portTerm"), results=$("#portResults");
  const hint="Search the latest SNMP readings. Run an inventory poll or open Live ports to index a device.";
  function ports(value=""){
    term.value=value.slice(0,120);
    results.textContent=hint;
    finder.showModal();
    term.focus();
    if(term.value.trim().length>=2)search(term.value.trim(),0);
  }
  async function search(q,offset){
    const seq=++portRequest;
    results.textContent="Searching ports...";
    try{
      const data=await api("/api/ports?"+new URLSearchParams({q,offset}));
      if(seq!==portRequest)return;
      const rows=data.rows.map(r=>{
        const protocol=r.oper||"unknown",status=r.admin==="down"?"admin down":protocol;
        const rx=r.rx==null?"RX unavailable":`RX ${Number(r.rx).toFixed(2)} dBm${r.rx_at!==r.polled_at?" &middot; measured "+formatTime(r.rx_at):""}`;
        return `<a class="port-result" href="/devices/${r.device_id}?port=${encodeURIComponent(r.name)}#snmp">
          <b>${esc(r.device__name||r.device__ip)} &middot; ${esc(r.name)}</b>
          <span class="${status==="up"?"g":status==="down"?"r":""}">${esc(status)} / ${esc(protocol)}</span>
          <span>${esc(r.description||"No description")}</span>
          <small>${esc(r.device__ip)} &middot; Polled ${formatTime(r.polled_at)}</small><small>${rx}</small></a>`;
      }).join("");
      results.innerHTML=`<p>${data.indexed} of ${data.total} devices indexed &middot; Status / Protocol</p>
        ${rows||"<b>No matching ports</b><p>"+hint+"</p>"}
        <div class="run-label">${offset?'<button class="b" data-page="-1">Previous</button>':""}
        ${data.more?'<button class="b" data-page="1">Next</button>':""}</div>`;
      results.querySelectorAll("button").forEach(b=>b.onclick=()=>search(q,offset+Number(b.dataset.page)*50));
      finder.scrollTop=0;
    }catch(e){if(seq===portRequest)results.innerHTML=errorState("Could not search ports",e)}
  }
  finder.onclose=()=>{portRequest++};
  $("#portSearch").onsubmit=e=>{e.preventDefault();search(term.value.trim(),0)};
  $("#findPorts")?.addEventListener("click",()=>ports($("#q").value));
  return {refresh,pin,ports,maintenance};
})();
