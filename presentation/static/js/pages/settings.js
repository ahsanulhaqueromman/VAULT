/* VAULT - pages/settings.js
   Settings page: backup schedule, parallel sessions, log retention, notification sounds.
   Loaded by presentation/templates/base.html on every screen; all scripts share one global scope (see core/helpers.js). */

/* Branding is saved independently of the scheduler form. */
(()=>{
  const file=$("#logoFile");
  if(!file)return;
  const preview=$("#logoPreview"),original=preview.src,save=$("#logoSave"),choose=$("#logoChoose"),reset=$("#logoReset"),status=$("#logoStatus");
  let pending=null;
  function busy(on){
    choose.disabled=reset.disabled=on;
    save.disabled=on||!pending;
  }
  choose.onclick=()=>file.click();
  file.onchange=async()=>{
    const image=file.files[0];
    if(!image)return;
    file.value="";pending=null;busy(true);
    status.textContent="Preparing preview…";
    try{
      if(!["image/png","image/jpeg","image/webp"].includes(image.type)||image.size>2*1024*1024)
        throw new Error("Choose a PNG, JPEG or WebP up to 2 MB.");
      const bitmap=await createImageBitmap(image);
      const scale=Math.min(360/bitmap.width,232/bitmap.height,1);
      const canvas=document.createElement("canvas");
      canvas.width=Math.max(1,Math.round(bitmap.width*scale));
      canvas.height=Math.max(1,Math.round(bitmap.height*scale));
      const ctx=canvas.getContext("2d");
      ctx.drawImage(bitmap,0,0,canvas.width,canvas.height);
      bitmap.close();
      const bytes=ctx.getImageData(0,0,canvas.width,canvas.height).data;
      let binary="";
      for(let i=0;i<bytes.length;i+=8192)binary+=String.fromCharCode(...bytes.subarray(i,i+8192));
      pending={width:canvas.width,height:canvas.height,pixels:btoa(binary)};
      preview.src=canvas.toDataURL();
      status.textContent="Preview only. Select Save logo to apply it for everyone.";
    }catch(e){
      preview.src=$(".brand .mark img").src;
      status.textContent=e instanceof DOMException?"Cannot read this image. Choose another file.":e.message;
    }finally{busy(false)}
  };
  async function applyLogo(restore){
    busy(true);status.textContent="Saving…";
    try{
      await api("/api/settings/logo",restore?{method:"DELETE"}:J("PUT",pending));
      pending=null;
      preview.src=$(".brand .mark img").src=original+"?v="+Date.now();
      status.textContent=restore?"Default logo restored.":"Logo saved for all users.";
    }catch(e){
      status.textContent=e.message;
      if(restore)throw e;
    }
    finally{busy(false)}
  }
  save.onclick=()=>applyLogo(false);
  reset.onclick=()=>confirmAction({title:"Restore the BdREN logo?",message:"This removes the custom logo from sign-in and the sidebar for everyone.",confirm:"Restore default",danger:false,run:()=>applyLogo(true)});
})();

/* ---------- settings: schedule ---------- */
const sfrm=$("#sfrm")||document.createElement("form");     /* placeholder form on the other screens */
const schedDaysInput=sfrm.elements.sched_days;
const schedDatePicker=$("#schedDatePicker");
function selectedSchedDays(){return String(schedDaysInput?.value??"").split(",").map(v=>Number(v.trim())).filter(v=>Number.isInteger(v)&&v>=1&&v<=31)}
function updateSchedDays(){
  const selected=selectedSchedDays();
  schedDatePicker.querySelectorAll("button[data-day]").forEach(btn=>{const on=selected.includes(Number(btn.dataset.day));btn.classList.toggle("selected",on);btn.setAttribute("aria-pressed",on?"true":"false")});
  $("#schedDaysSummary").textContent=selected.length?selected.map(d=>d+(d%10===1&&d!==11?"st":d%10===2&&d!==12?"nd":d%10===3&&d!==13?"rd":"th")).join(", ")+" selected":"Choose at least one day";
}
function buildSchedDatePicker(){
  if(!schedDatePicker||schedDatePicker.dataset.ready)return;
  schedDatePicker.dataset.ready="1";
  for(let day=1;day<=31;day++){const btn=document.createElement("button");btn.type="button";btn.dataset.day=String(day);btn.textContent=String(day);btn.title=`Run backup on day ${day} of each month`;btn.setAttribute("aria-label",`Day ${day}`);btn.setAttribute("aria-pressed","false");btn.onclick=()=>{let days=selectedSchedDays();days=days.includes(day)?days.filter(d=>d!==day):[...days,day].sort((a,b)=>a-b);schedDaysInput.value=days.join(",");updateSchedDays()};schedDatePicker.appendChild(btn)}
  updateSchedDays();
}
function schedUi(){
  const m=sfrm.elements.sched_mode.value, label=$("#lEvery"), input=sfrm.elements.sched_every;
  label.hidden=m==="daily"||m==="semimonthly";
  $("#lAt").hidden=!(m==="daily"||m==="semimonthly");
  $("#lDays").hidden=m!=="semimonthly";
  const help=$("#schedModeHelp");
  if(m==="days"){
    label.firstChild.textContent="Repeat every (days)";input.min="1";input.max="3650";input.value=Math.max(1,Number(input.value)||1);
    help.textContent="";
  } else if(m==="interval"){
    label.firstChild.textContent="Repeat every (minutes)";input.min="5";input.max="10080";input.value=Math.max(5,Number(input.value)||60);
    help.textContent="Minimum 5 minutes.";
  } else {
    help.textContent="";
  }
}
let settingsLoaded=false;
function setSettingsReady(ready){
  settingsLoaded=!!ready;
  document.querySelectorAll('#sfrm button[type="submit"], button[type="submit"][form="sfrm"]').forEach(b=>b.disabled=!ready);
}
if($("#sfrm")){buildSchedDatePicker();sfrm.elements.sched_mode.onchange=schedUi;setSettingsReady(false)}
/* ---- settings tab (admin only): performance and schedule ---- */
const settingsJump=$("#settingsJump");
if(settingsJump){
  const headings=[...document.querySelectorAll("#settings .card h3")];
  headings.forEach((heading,i)=>{
    heading.tabIndex=-1;
    settingsJump.add(new Option(heading.textContent.trim(),String(i)));
  });
  settingsJump.addEventListener("change",()=>{
    if(!settingsJump.value)return;
    const heading=headings[Number(settingsJump.value)];
    heading.focus({preventScroll:true});
    heading.closest(".card").scrollIntoView({block:"start"});
    settingsJump.value="";
  });
}
async function loadSettings(){
  let s;
  try{
    s=await api("/api/settings");
  }catch(err){
    setSettingsReady(false);
    sfrm.hidden=true;
    let box=$("#settingsLoadErr");
    if(!box){box=document.createElement("div");box.id="settingsLoadErr";sfrm.before(box)}
    box.innerHTML=errorState("Could not load system settings",err);
    return;
  }
  $("#settingsLoadErr")?.remove();
  sfrm.hidden=false;
  setSettingsReady(true);
  const f=sfrm.elements;
  f.workers.value=s.workers;f.sched_on.checked=s.sched_on==="1";f.sched_mode.value=s.sched_mode;f.sched_every.value=s.sched_every;savedSchedAt=s.sched_at||"02:00";f.sched_at.value=format12hTime(savedSchedAt);f.sched_days.value=s.sched_days||"1,15";f.sched_catchup.checked=s.sched_catchup!=="0";f.log_retention_months.value=s.log_retention_months||"0";savedKeep=f.log_retention_months.value;updateSchedDays();
  f.change_backup.checked=s.change_backup==="1";
  $("#chgState").textContent=s.change_backup==="1"?"On · watching the Session Log":"Off";
  $(".change-card").classList.toggle("is-on",s.change_backup==="1");
  f.hardware_alarms.checked=s.hardware_alarms!=="0";
  f.alarm_sound.checked=s.alarm_sound!=="0";
  $("#hwState").textContent=s.hardware_alarms!=="0"?"On · reading the devices' syslog":"Off";
  $(".hw-card").classList.toggle("is-on",s.hardware_alarms!=="0");
  f.device_down_alert.checked=s.device_down_alert!=="0";
  f.device_down_sound.checked=s.device_down_sound!=="0";
  $("#downState").textContent=s.device_down_alert!=="0"?"On · watching ping reachability":"Off";
  $(".down-card").classList.toggle("is-on",s.device_down_alert!=="0");
  f.change_alert.checked=s.change_alert!=="0";
  $("#caState").textContent=s.change_alert!=="0"?"On · after every backup that saves a change":"Off";
  $(".ca-card").classList.toggle("is-on",s.change_alert!=="0");
  f.break_glass.checked=s.break_glass!=="0";
  $("#bgState").textContent=s.break_glass!=="0"?"On · checked every minute":"Off";
  $(".bg-card").classList.toggle("is-on",s.break_glass!=="0");
  f.snmp_poll_on.checked=s.snmp_poll_on==="1";
  f.snmp_poll_minutes.value=s.snmp_poll_minutes||"30";
  f.snmp_cpu_threshold.value=s.snmp_cpu_threshold||"80";
  f.snmp_health_alert.checked=s.snmp_health_alert!=="0";
  f.snmp_reboot_alert.checked=s.snmp_reboot_alert!=="0";
  $("#snmpState").textContent=s.snmp_poll_on==="1"?`On · every ${s.snmp_poll_minutes||"30"} minutes`:"Off · manual poll only";
  $(".snmp-card").classList.toggle("is-on",s.snmp_poll_on==="1");
  if(typeof loadSnmpProfiles==="function")loadSnmpProfiles();
  $("#chgLast").textContent=s.change_backup_last_text?`${fmtBdDateTime(s.change_backup_last_text,true)} · ${fmtNum(+s.change_backup_last_count||0)} device${s.change_backup_last_count==="1"?"":"s"}`:"None yet";
  $("#schedState").textContent=s.sched_on==="1"?(s.running?"Enabled · backup in progress":"Enabled · waiting for the next run"):"Disabled";
  $("#schedNextText").textContent=(s.next_run?fmtBdDateTime(s.next_run):"Off");
  $("#schedLastText").textContent=(s.sched_last_text?fmtBdDateTime(s.sched_last_text,true):"None yet");
  schedUi();
  loadCapacity();
}
/* ---- capacity planner (Performance card): how long a full backup takes with N parallel SSH sessions ----
   Uses the real average time per device of recent jobs; 25 s is assumed until a job has run. */
let capAvg=null,capMeasured=false,capDevices=null;
async function loadCapacity(){
  try{
    const [h,count]=await Promise.all([api("/api/jobs/history?limit=10"),api("/api/devices?count_only=1")]);
    capDevices=count.total;
    const v=h.jobs.map(j=>j.avg_device_s).find(x=>x!=null);capMeasured=v!=null;capAvg=v!=null?v:25;
  }catch(e){capDevices=null;capAvg=25;capMeasured=false}
  paintCapacity();
}
function paintCapacity(){
  const box=$("#capPlan");if(!box||capAvg==null)return;
  if(capDevices==null){box.textContent="Capacity estimate unavailable. Refresh to retry.";return}
  const avg=Number(capAvg)||25;
  const cap=+sfrm.elements.workers.max||50,n=capDevices,w=Math.max(1,Math.min(cap,+sfrm.elements.workers.value||1));
  const est=s=>{s=Math.round(s);if(s<90)return s+" seconds";const m=Math.round(s/60);return m<90?m+" minutes":`${Math.floor(m/60)} h ${m%60} min`};
  const dur=w2=>Math.ceil(n/w2)*avg;
  const target=30*60,rec=Math.min(cap,Math.max(1,Math.ceil(n*avg/target)));
  const over=dur(w)>target&&w<rec;
  box.className="planner "+(over?"warn":"ok");
  box.innerHTML=n?`<div class="pl-head"><b>Capacity planner</b><span>${capMeasured?`measured ${avg} s per device (recent jobs)`:"estimate: 25 s per device until the first job runs"}</span></div>
    <div class="pl-grid"><span><small>Devices</small><b>${n.toLocaleString("en-US")}</b></span><span><small>Parallel sessions</small><b>${w}</b></span>
    <span><small>Full backup takes about</small><b>${est(dur(w))}</b></span><span><small>Suggested for under 30 min</small><b>${rec}${rec>=cap&&dur(cap)>target?" (maximum)":""}</b></span></div>
    <p>${over?`With ${w} session${w===1?"":"s"}, backing up all ${n} devices takes about ${est(dur(w))}. Set <b>${rec}</b> to finish in about ${est(dur(rec))}.`:
      `With ${w} sessions a full run of ${n} devices finishes in about ${est(dur(w))}. More sessions finish sooner but open more SSH logins at the same time.`}</p>`
    :`<p>Add devices to see how long a full backup will take.</p>`;
}
if($("#sfrm"))sfrm.elements.workers.addEventListener("input",paintCapacity);

let savedKeep="0",savedSchedAt="02:00";   /* stored retention & run-time values */
sfrm.onsubmit=async e=>{
  e.preventDefault();
  if(!settingsLoaded){toast("System settings have not loaded yet. Reload and try again.",{type:"error"});return}
  const f=sfrm.elements;
  try{
    const mode=f.sched_mode.value,needsAt=mode==="daily"||mode==="semimonthly";
    if(mode==="semimonthly"&&!selectedSchedDays().length){
      throw Object.assign(new Error("Choose at least one backup day of the month."),{field:"sched_days"});
    }
    const schedAt=needsAt?parse12hTime(f.sched_at.value):savedSchedAt;
    const b={workers:f.workers.value,sched_on:f.sched_on.checked?"1":"0",sched_mode:mode,sched_at:schedAt,
      sched_catchup:f.sched_catchup.checked?"1":"0",log_retention_months:f.log_retention_months.value,change_backup:f.change_backup.checked?"1":"0",hardware_alarms:f.hardware_alarms.checked?"1":"0",alarm_sound:f.alarm_sound.checked?"1":"0",device_down_alert:f.device_down_alert.checked?"1":"0",device_down_sound:f.device_down_sound.checked?"1":"0",break_glass:f.break_glass.checked?"1":"0",change_alert:f.change_alert.checked?"1":"0",snmp_poll_on:f.snmp_poll_on.checked?"1":"0",snmp_poll_minutes:f.snmp_poll_minutes.value,snmp_cpu_threshold:f.snmp_cpu_threshold.value,snmp_health_alert:f.snmp_health_alert.checked?"1":"0",snmp_reboot_alert:f.snmp_reboot_alert.checked?"1":"0"};
    if(!needsAt)b.sched_every=f.sched_every.value;
    if(mode==="semimonthly")b.sched_days=f.sched_days.value;
    const keep=b.log_retention_months,shorter=keep!=="0"&&(savedKeep==="0"||+keep<+savedKeep);
    if(shorter){      /* a shorter file retention deletes saved configurations: ask first */
      if(!await confirmAction({title:`Keep logs and backup files for ${keep} month${keep==="1"?"":"s"} only?`,message:`Logs and backup files older than ${keep} month${keep==="1"?"":"s"} will be deleted within 24 hours. The newest backup of each device, protected rollback copies and the latest successful collection entry per IP are kept. This cannot be undone.`,confirm:"Save and delete old files",run:()=>api("/api/settings",J("PUT",b))}))return;
    }else await api("/api/settings",J("PUT",b));
    toast("Your settings were saved and are now in effect.",{title:"Settings saved"});loadSettings();
  }catch(err){formError(sfrm,err)}
};
// Event-specific sound preferences are stored locally in this browser.
const soundGroups={backup:"soundBackup",delete:"soundDelete",add:"soundAdd",system:"soundSystem",device:"soundDevice"};
function loadSoundPreferences(){const p=sfx.prefs;Object.entries(soundGroups).forEach(([group,id])=>{const el=$("#"+id);if(el)el.checked=!!p[group]})}
Object.entries(soundGroups).forEach(([group,id])=>{const el=$("#"+id);if(el)el.addEventListener("change",()=>{sfx.setPref(group,el.checked);if(el.checked)sfx.play(({backup:"done",delete:"del",add:"add",system:"ok",device:"down"})[group]);toast(`${group[0].toUpperCase()+group.slice(1)} sound ${el.checked?"enabled":"disabled"}`)})});
document.querySelectorAll("[data-test-sound]").forEach(btn=>btn.addEventListener("click",()=>{const kind=btn.dataset.testSound,group=({done:"backup",del:"delete",add:"add",ok:"system",down:"device",up:"device"})[kind];if(!sfx.on){sfx.set(true);paintSnd()}if(!sfx.prefs[group]){sfx.setPref(group,true);loadSoundPreferences()}sfx.play(kind)}));
loadSoundPreferences();

/* Notification sounds > Hardware alarm > Test sound: one round of the alarm tone (core/alarm.js) */
$o("[data-alarm-test]").addEventListener("click",()=>{if(typeof alarmUpdate==="function"&&alarmUpdate.test)alarmUpdate.test()});
