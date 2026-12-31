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
let bkPage=null,bkRequest=0,bkTimer,bkSelectedFilter=null;
let bkLoadedFilter=null,bkSelectionEdits=null;
function invalidateBackupSelection(){
  bkLoadedFilter=null;
  bkSelectionEdits=null;
  $("#bkAll").disabled=true;
}
const bkSelectionKey=()=>JSON.stringify([bkFocus,$("#bkSearch")?.value.trim()]);
const bkParams=()=>pageParams("backups",{q:($("#bkSearch")?.value||"").trim(),focus:bkFocus||""});
async function loadBackups(){
  clearTimeout(bkTimer);
  const seq=++bkRequest,filter=bkSelectionKey();
  invalidateBackupSelection();
  try{
    const data=await api("/api/backups?"+bkParams());
    if(seq!==bkRequest)return;
    bkPage=data.pagination;
    bkData=data.rows||data;
    if(bkFocus&&!bkData.length){bkFocus=null;return loadBackups()}
    bkLoadedFilter=filter;
    renderBackups();
  }catch(err){
    if(seq!==bkRequest)return;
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
  const filtered=bkData,g=bkData,bar=serverBar("backups",bkPage);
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
  :((bkPage?.unfiltered??bkData.length)?`<div class="empty"><b>No matching backups</b>Try another device name or backup date.</div>`:`<div class="empty"><b>No devices yet</b>Add a device first, then its dated backup folders will appear here.<div class="empty-act"><a class="b p" href="/devices">Go to Device Inventory</a></div></div>`));
  updBk();
  if(targetBackupDevice!==null){
    const device=devs.find(x=>x.id===targetBackupDevice);targetBackupDevice=null;
    if(device){api("/api/backup-tree/"+device.id).then(async tree=>{
      if(!tree.device)return toast("No configuration backup saved yet.",{type:"info"});
      // Ensure the target device is visible even if the Backups tab had a search/filter active.
      if(bkSearchInput && bkSearchInput.value){bkSearchInput.value="";}
      /* show ONLY the clicked device (other devices are hidden until "Show all devices") */
      bkFocus=tree.device;selBk.clear();PAGES.backups=1;await loadBackups();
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
    const active=location.hash==="#search"?"cfgForm":"folderPanel";
    tabs.forEach(tab=>{
      const id=tab.getAttribute("aria-controls");
      document.getElementById(id).hidden=id!==active;
      tab.setAttribute("aria-pressed",String(id===active));
    });
  }
  tabs.forEach(tab=>tab.addEventListener("click",()=>{
    const panel=tab.getAttribute("aria-controls");
    const hash=panel==="cfgForm"?"#search":"";
    history.replaceState(history.state,"",location.pathname+location.search+hash);
    showBackupView();
    $(panel==="cfgForm"?"#cfgQ":"#bkSearch").focus({preventScroll:true});
  }));
  window.addEventListener("hashchange",showBackupView);
  showBackupView();
}
const bkSearchInput=$("#bkSearch");
bkSearchInput?.addEventListener("input",()=>{
  bkFocus=null;PAGES.backups=1;bkRequest++;
  invalidateBackupSelection();
  clearTimeout(bkTimer);bkTimer=setTimeout(loadBackups,250);
});
const bkSearchClear=$("#bkSearchClear");
if(bkSearchClear){bkSearchClear.addEventListener("click",()=>{if(bkSearchInput)bkSearchInput.value="";bkFocus=null;PAGES.backups=1;loadBackups();bkSearchInput?.focus()});}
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
  Promise.resolve(({view:()=>viewFile(d,f),diff:()=>diffFile(d,p,f),del:()=>delFile(d,f),delall:()=>delDevBk(d),more:()=>toggleOlder(b,d),unfocus:()=>{bkFocus=null;PAGES.backups=1;loadBackups()}})[a]()).catch(err=>toast(err.message,{type:"error"}));
}
$o("#bkList").addEventListener("click",bkClick);
const E=encodeURIComponent;
/* after a delete: reload the list; if one device is in focus, reopen its dated folders so the file is gone from the tree */
async function afterBkDelete(){
  if(PAGE==="device"&&devPageId!==null)loadDevicePage(devPageId);
  if(PAGE!=="backups")return;          /* the list below exists only on the Configuration Backups screen */
  selBk.clear();
  await loadBackups();
  if(!bkFocus)return;
  const row=bkData.find(x=>x.name===bkFocus),box=document.querySelector("#bkList .device-tree");
  if(row&&row.device_id&&box){box.hidden=false;box.dataset.loaded="1";try{renderDeviceTree(await api("/api/backup-tree/"+row.device_id),box)}catch(err){toast(err.message,{type:"error"})}}
}
window.delFile=async(d,f)=>{if(await confirmAction({title:"Delete this backup file?",message:"This version will be removed from disk and cannot be restored.",detail:d+"  /  "+f,confirm:"Delete backup",run:()=>api(`/api/backups/${E(d)}/${f.split("/").map(E).join("/")}`,{method:"DELETE"})})){toast("The selected version was removed from disk.",{title:"Backup deleted"});sfx.play("del");afterBkDelete()}};
window.delDevBk=async d=>{if(await confirmAction({title:"Delete all versions?",message:"Every saved backup of this device will be removed from disk. This cannot be undone.",detail:d,confirm:"Delete all versions",run:()=>api(`/api/backups/${E(d)}`,{method:"DELETE"})})){toast("Every saved version of this device was removed from disk.",{title:"Backups deleted"});sfx.play("del");afterBkDelete()}};
/* select devices in the Backups tab, then download their files as a zip or delete them */
function updBk(){
  const n=selBk.size;$("#bkCount").textContent=n?n+" selected":"";
  const visible=bkData.filter(d=>d.count>0), control=$("#bkAll");
  const selected=visible.filter(d=>selBk.has(d.name)).length;
  control.disabled=bkLoadedFilter!==bkSelectionKey()||!!bkSelectionEdits;
  control.checked=bkPage?.pages>1 ? n>0 && bkSelectedFilter===bkSelectionKey() && selected===visible.length :
    !!visible.length && selected===visible.length;
  control.indeterminate=!control.checked && selected>0;
  ["#bkDlSel","#bkDlAll","#bkDelSel"].forEach(i=>$(i).disabled=!n);
  $("#bkClearSelection").hidden=!n&&!bkSelectionEdits;
  $("#bkBar").hidden=!n&&!(bkPage?.unfiltered??bkData.length);
}
function syncBackupChecks(){
  bkSelectedFilter=null;
  for(const box of document.querySelectorAll("#bkList .bksel")){
    box.checked=!box.disabled&&selBk.has(box.value);
  }
  updBk();
}
$o("#bkClearSelection").onclick=()=>{
  bkSelectionEdits=null;
  selBk.clear();
  syncBackupChecks();
};
$o("#bkList").addEventListener("change",e=>{
  if(!e.target.classList.contains("bksel"))return;
  bkSelectionEdits?.add(e.target.value);
  bkSelectedFilter=null;
  e.target.checked?selBk.add(e.target.value):selBk.delete(e.target.value);
  updBk();
});
$o("#bkAll").onchange=async e=>{
  const control=e.target,checked=control.checked,seq=bkRequest;
  if(bkLoadedFilter!==bkSelectionKey()||bkSelectionEdits)return updBk();
  const edits=new Set();
  bkSelectionEdits=edits;
  control.disabled=true;
  $("#bkClearSelection").hidden=false;
  try{
    const names=bkPage?.pages>1?(await api("/api/backups?"+bkParams()+"&names=1")).names:
      bkData.filter(d=>d.count>0).map(d=>d.name);
    if(bkSelectionEdits!==edits||seq!==bkRequest||bkLoadedFilter!==bkSelectionKey())return;
    bkSelectedFilter=checked&&!edits.size?bkLoadedFilter:null;
    for(const name of names){
      if(!edits.has(name))checked?selBk.add(name):selBk.delete(name);
    }
    renderBackups();
  }catch(err){if(bkSelectionEdits===edits)toast(err.message,{type:"error"})}
  finally{
    if(bkSelectionEdits===edits){bkSelectionEdits=null;updBk()}
  }
};
async function pruneUnavailableSelection(submitted){
  // A filtered page cannot establish whether a folder still exists. Only
  // fetch the unfiltered name list after a ZIP conflict, never on normal paging.
  const data=await api("/api/backups?"+pageParams("backups",{names:1}));
  if(!Array.isArray(data?.names))return false;
  const available=new Set(data.names);
  let removed=0;
  for(const name of submitted){
    if(!available.has(name)&&selBk.delete(name))removed++;
  }
  if(!removed)return false;
  syncBackupChecks();
  toast(selBk.size?"Unavailable folders removed from selection. Review the remaining selection and download again.":
    "The selected folders are no longer available. Selection cleared.",{type:"warning"});
  return true;
}
async function dlZip(all){
  const names=[...selBk];
  if(!names.length)return toast("Tick one or more devices that have saved backups, then download again.",{type:"warning",title:"No backups selected"});
  const button=all?$("#bkDlAll"):$("#bkDlSel");
  const oldLabel=button.textContent;button.disabled=true;button.textContent="Preparing ZIP…";
  try{
    const r=await fetch("/api/backups/download",{method:"POST",headers:headers(true),body:JSON.stringify({names,all})});
    if(r.status===401){location.href="/login";return}
    if(r.status===409 && await pruneUnavailableSelection(names))return;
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
  const names=[...selBk];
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
function fillViewer(text,html){vRaw=text;const pre=$("#vBody");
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
window.viewFile=async(d,f)=>{
  const seq=openViewer(f,d);
  const url=`/api/backups/${E(d)}/${f.split("/").map(E).join("/")}`;
  try{
    const t=await api(url);
    if(seq===vSeq){
      vDownloadUrl=url+"?download=1";
      fillViewer(t);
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
