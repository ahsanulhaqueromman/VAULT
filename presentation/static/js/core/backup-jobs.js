/* VAULT - core/backup-jobs.js
   Starting a backup and following it, on every page: the "Backup running" chip in the top bar, and on
   Device Inventory also the progress bar, the Stop button and the Run / Delete buttons of the toolbar. */

/* ---- backup jobs: start a job, then poll the server for progress until it finishes (ids empty = all devices) ---- */
/* One backup job runs at a time on the server. trackJob() follows it (progress bar + "Backup running" bar with a Stop button),
   whoever started it: this page, another user or the schedule. So "A backup is already running" is never a dead end. */
let jobTracking=null,jobStopping=false;
async function trackJob(job){
  if(jobTracking)return;
  jobTracking=job;jobStopping=false;manualJob=true;
  const bar=$o("#prog"),fill=bar.firstElementChild||bar,jb=$o("#jobBar");bar.style.display="block";fill.style.width="2%";
  $o("#jobTx").textContent="Backup running";$o("#jobStop").disabled=false;jb.hidden=false;
  $("#jobChipTx").textContent="Backup running";$("#jobChip").hidden=false;      /* visible in the top bar on every page */
  try{
    let pollFails=0;
    while(true){
      let j;
      try{
        j=await api("/api/jobs/"+job);
        pollFails=0;
      }catch(pollErr){
        if(pollErr.status===404||++pollFails>=5)throw pollErr;
        $o("#jobTx").textContent="Reconnecting to backup status…";
        await new Promise(r=>setTimeout(r,2000));
        continue;
      }
      const pct=j.total>0?Math.min(100,Math.max(2,(j.done/j.total)*100)):2;
      fill.style.width=pct+"%";
      /* j.phase: e.g. "Retrying 3 devices that failed" during the job's automatic second pass */
      $o("#jobTx").textContent=jobStopping?"Stopping the backup…":j.phase?`${j.phase} (first pass: ${j.done} of ${j.total} done)`:`Backup running: ${j.done} of ${j.total} devices done`;
      $("#jobChipTx").textContent=jobStopping?"Stopping backup":j.phase?j.phase.replace(/ that failed.*/,""):`Backup ${j.done} / ${j.total}`;
      if(j.finished){
        const c=s=>j.results.filter(r=>r.status===s).length;
        const bad=c("FAILED"),good=c("SUCCESS")+c("UNCHANGED"),skipped=c("CANCELLED"),missing=j.unattempted||0;
        const complete=!bad&&!skipped&&!missing;
        sfx.play(complete?"done":good?"warn":"error");
        toast(`${c("SUCCESS")} saved with changes, ${c("UNCHANGED")} unchanged, ${bad} failed`+(skipped?`, ${skipped} skipped because the job was stopped`:"")+(missing?`, ${missing} without a recorded result`:"")+".",
              {type:complete?"success":good?"warning":"error",title:missing?"Backup interrupted":complete?"Backup completed":good?"Backup finished with problems":"Backup failed",
               action:bad||missing?{label:"See why in Backup Jobs",run:()=>showTab("jobs")}:null});break}
      await new Promise(r=>setTimeout(r,1000));
    }
  }catch(err){toast(err.message,{type:"error"})}
  jobTracking=null;manualJob=false;jb.hidden=true;$("#jobChip").hidden=true;setTimeout(()=>{if(!jobTracking)bar.style.display="none"},800);if(PAGE==="devices")loadDevices();else if(PAGE==="jobs")loadJobs();
}
/* follow a backup that is already running on the server (after a page refresh, or one started by someone else) */
async function resumeJob(){
  try{const a=await api("/api/jobs/active");if(a.job){trackJob(a.job);return true}}catch(e){}
  return false;
}
async function runBackup(ids){
  if(jobTracking)return toast("A backup is running. Wait for it to finish, or stop it with Stop backup.");
  try{const {job}=await api("/api/backup",J("POST",{ids}));trackJob(job)}
  catch(err){
    if(err.status===409&&await resumeJob())toast("A backup is already running. Its progress is shown here: wait for it, or stop it.");
    else toast(err.message,{type:"error"});
  }
}
$("#jobChip").onclick=()=>showTab("devices");
$o("#jobStop").onclick=async()=>{
  if(await confirmAction({title:"Stop the running backup?",message:"Devices that have not started yet are skipped. Sessions already in progress finish on their own.",confirm:"Stop backup",danger:false,run:()=>api("/api/jobs/cancel",{method:"POST"})})){
    jobStopping=true;$o("#jobStop").disabled=true;$o("#jobTx").textContent="Stopping the backup…";
  }
};
$o("#delSel").onclick=async()=>{
  const ids=[...selected];
  if(!ids.length)return toast("Select one or more devices first.",{type:"warning",title:"No device selected"});
  let r;
  if(await confirmAction({title:`Delete ${ids.length} selected device${ids.length===1?"":"s"}?`,message:"Saved backup files stay on disk.",confirm:"Delete",run:async()=>{r=await api("/api/devices/delete",J("POST",{ids}))}})){selected.clear();toast(r.deleted+" device(s) deleted");sfx.play("del");loadDevices()}
};
$o("#delAll").onclick=async()=>{
  const total=devMeta.counts.all;   /* the whole inventory, from the Device Inventory page (devices.js) */
  if(!total)return toast("The device list is already empty.",{type:"info",title:"Nothing to delete"});
  let r;
  if(await confirmAction({title:`Delete ALL ${fmtNum(total)} devices?`,message:"This cannot be undone. Saved backup files stay on disk.",confirm:"Delete all devices",typed:"DELETE",run:async()=>{r=await api("/api/devices/delete",J("POST",{all:true}))}})){selected.clear();pingMap={};toast(r.deleted+" device(s) deleted");sfx.play("del");loadDevices()}
};
/* Keep exceptional approval out of the normal selection toolbar. The backend guard remains unchanged. */
function selectedSmallerDevice(){
  if(selected.size!==1)return null;
  return devRows.find(d=>selected.has(d.id)&&d.backup_enabled!==false&&d.last_status==="FAILED")||null;
}
$o("#approveSmaller").onclick=async()=>{
  const d=selectedSmallerDevice();
  if(!d||jobTracking)return;
  let job;
  const ok=await confirmAction({
    title:"Approve a smaller configuration for "+d.ip+"?",
    message:"Use only after independently confirming a planned reduction. A partial reply can look like a valid configuration.",
    detail:"One collection only. The previous snapshot is protected from automatic pruning. This approval is audited.",
    typed:d.ip,confirm:"Approve and collect",danger:false,warn:true,
    run:async()=>{({job}=await api("/api/backup",J("POST",{ids:[d.id],confirm_smaller_for:d.ip})))}
  });
  if(ok)trackJob(job);
};
$o("#runAll").onclick=()=>runBackup([]);
$o("#runSel").onclick=()=>{const ids=[...selected];ids.length?runBackup(ids):toast("Select one or more devices first.",{type:"warning",title:"No device selected"})};
$o("#retryFailed").onclick=async()=>{
  /* every device whose last backup failed, from the server (the table holds only the page on screen) */
  let failed;
  try{failed=(await api("/api/devices?"+new URLSearchParams({page:1,filter:"failed",ids_only:1}))).ids}
  catch(e){return toast(e.message,{type:"error"})}
  if(!failed.length)return toast("Every device's last backup succeeded, so there is nothing to retry.",{type:"info",title:"Nothing to retry"});
  runBackup(failed);
};
