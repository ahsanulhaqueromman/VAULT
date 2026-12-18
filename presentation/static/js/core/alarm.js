/* VAULT - core/alarm.js
   Ringing hardware alarms: while a power supply, fan or temperature alarm is open and nobody has silenced it, every
   open screen shows a red alarm panel, plays the alarm sound and flashes the tab title. It keeps ringing for whoever opens VAULT
   next, until an operator or administrator presses Silence (stored on the server, for everyone, in the audit
   trail). The alarm itself stays open in the bell and on the Dashboard until the device reports the part is fine.
   "Mute here" only stops the sound in this browser, until a new alarm comes.
   Data: the "ringing" part of GET /api/notifications (core/notifications.js polls it and calls alarmUpdate).
   Sound: static/sounds/hardware-alarm.mp3 on a loop. Browsers only allow sound after a click or key press on
   the page, so until then the panel says so. Device text comes from syslog: always escaped. */
const alarmUpdate=(()=>{
  const MUTE_KEY="vault.alarm.muted";
  const muted=()=>{try{return new Set(JSON.parse(localStorage.getItem(MUTE_KEY)||"[]"))}catch(e){return new Set()}};
  const saveMuted=s=>{try{localStorage.setItem(MUTE_KEY,JSON.stringify([...s].slice(-200)))}catch(e){}};
  let rows=[],canSilence=false,soundOn=false,titleTimer=null,folded=new Set(),busy=false,lastRenderKey="";
  const baseTitle=document.title;

  const box=document.createElement("section");
  box.className="alarm";box.hidden=true;
  box.setAttribute("role","alert");box.setAttribute("aria-labelledby","alarmTitle");
  document.body.append(box);
  const mountBox=()=>{
    const host=rows.length?(document.querySelector("dialog[open]")||document.body):document.body;
    if(box.parentElement!==host)host.append(box);
  };
  document.addEventListener("close",e=>{if(e.target instanceof HTMLDialogElement&&box.parentElement===e.target)mountBox()},true);
  new MutationObserver(()=>{if(rows.length)mountBox()}).observe(document.body,{subtree:true,attributes:true,attributeFilter:["open"]});

  /* ---- sound: presentation/static/sounds/hardware-alarm.mp3 (digital alarm clock), looped while ringing ----
     The file's address is on <body data-alarm-sound> (base.html, {% static %}). preload="none": the browser fetches
     it (about 470 KB, then cached) only when an alarm rings or Test sound is pressed, never on a normal page. */
  let player=null,blocked=false;
  function audio(){
    if(!player){
      const src=document.body.dataset.alarmSound;if(!src)return null;
      player=new Audio(src);player.loop=true;player.preload="none";player.volume=.9;
    }
    return player;
  }
  const canPlay=()=>!blocked;
  function startSound(){
    const a=audio();if(!a||!a.paused)return;
    a.play().then(()=>{if(blocked){blocked=false;render()}})
      .catch(e=>{if(e&&e.name==="NotAllowedError"&&!blocked){blocked=true;render()}});   /* no click on the page yet */
  }
  function stopSound(){if(player&&!player.paused){player.pause();player.currentTime=0}}
  /* the first click or key press anywhere lets the page make sound: start it then if an alarm is ringing */
  function unlock(){if(blocked)sync()}
  ["pointerdown","keydown"].forEach(ev=>document.addEventListener(ev,unlock,{capture:true,passive:true}));

  const loud=()=>{const m=muted();return rows.filter(r=>!m.has(r.id))};

  /* start or stop the sound and the tab title */
  function sync(){
    if(soundOn&&loud().length>0)startSound();else stopSound();
    if(rows.length&&!titleTimer){let on=false;titleTimer=setInterval(()=>{on=!on;document.title=on?`⚠ ALARM (${rows.length}) · VAULT`:baseTitle},1000)}
    if(!rows.length&&titleTimer){clearInterval(titleTimer);titleTimer=null;document.title=baseTitle}
  }

  /* ---- panel ---- */
  const ICON='<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 17h.01"/></svg>';
  function render(){
    if(!rows.length){lastRenderKey="";box.hidden=true;box.innerHTML="";mountBox();return}
    mountBox();
    box.hidden=false;
    const ids=rows.map(r=>r.id),isFolded=ids.every(id=>folded.has(id));
    const m=muted(),quiet=loud().length===0;
    box.classList.toggle("folded",isFolded);
    const renderKey=JSON.stringify({rows:rows.map(r=>[r.id,r.label,r.name,r.device_ip,r.first_at,r.text]),canSilence,soundOn,isFolded,blocked,muted:ids.filter(id=>m.has(id)),busy});
    if(renderKey===lastRenderKey&&box.firstChild)return;
    lastRenderKey=renderKey;
    let html="";
    if(isFolded){
      html=`<button class="alarm-pill" type="button" data-alarm-open${busy?" disabled":""}>${ICON}<span><b>${rows.length} hardware alarm${rows.length===1?"":"s"}</b> ${quiet?"muted here":"ringing"}</span></button>`;
    }else{
      const hint=soundOn&&!quiet&&!canPlay()?`<p class="alarm-hint">Click anywhere on the page to turn the alarm sound on.</p>`:"";
      const dis=busy?" disabled":"";
      html=`<div class="alarm-head">${ICON}<div><h2 id="alarmTitle">Hardware alarm${rows.length===1?"":"s"}</h2>
          <p>${rows.length===1?"A device reports a hardware fault.":`${rows.length} devices report a hardware fault.`} It rings on every open VAULT screen until someone silences it.</p></div>
          <button class="alarm-fold" type="button" data-alarm-fold title="Make this panel small" aria-label="Make the alarm panel small"${dis}>–</button></div>
        <ul class="alarm-list">${rows.map(r=>`<li data-key="${esc(r.id)}">
          <span class="alarm-what"><b>${esc(r.label)}</b> on <b>${esc(r.name||r.device_ip)}</b>${r.name?` <span class="t">${esc(r.device_ip)}</span>`:""}
            <small>Since ${esc(fmtBdDateTime(r.first_at))}${m.has(r.id)?" · muted here":""}${r.text?` · ${esc(r.text)}`:""}</small></span>
          ${canSilence?`<button class="b alarm-silence" type="button" data-alarm-silence="${r.id}"${dis}>Silence</button>`:""}</li>`).join("")}</ul>
        ${hint}
        <div class="alarm-acts">
          ${canSilence&&rows.length>1?`<button class="b p" type="button" data-alarm-silence-all${dis}>Silence all</button>`:""}
          ${quiet?"":`<button class="b" type="button" data-alarm-mute${dis}>Mute here</button>`}
          <button class="b" type="button" data-alarm-go${dis}>Open Dashboard</button>
          ${canSilence?"":`<span class="t">Only an operator or administrator can silence it for everyone.</span>`}
        </div>`;
    }
    morph(box,html,true);
  }

  async function silence(url){
    if(busy)return;busy=true;
    render();
    try{await api(url,J("POST",{}))}
    catch(e){if(e.status!==404)toast("Could not silence the alarm: "+(e.message||"try again"),{type:"error"})}
    finally{
      busy=false;
      render();
      if(typeof loadNotifications==="function")loadNotifications(true);
    }
  }

  box.addEventListener("click",e=>{
    const t=e.target.closest("button");if(!t)return;
    if(t.dataset.alarmSilence)silence(`/api/hardware-alarms/${encodeURIComponent(t.dataset.alarmSilence)}/silence`);
    else if("alarmSilenceAll" in t.dataset)silence("/api/hardware-alarms/silence");
    else if("alarmMute" in t.dataset){const m=muted();rows.forEach(r=>m.add(r.id));saveMuted(m);render();sync()}
    else if("alarmFold" in t.dataset){rows.forEach(r=>folded.add(r.id));render()}
    else if("alarmOpen" in t.dataset){folded.clear();render()}
    else if("alarmGo" in t.dataset)showTab("dashboard");
  });

  /* called by core/notifications.js with the "ringing" part of /api/notifications */
  const update=function(ringing){
    const next=(ringing&&ringing.rows)||[];
    rows=next;canSilence=!!(ringing&&ringing.can_silence);soundOn=!!(ringing&&ringing.sound);
    const now=new Set(next.map(r=>r.id));
    folded=new Set([...folded].filter(id=>now.has(id)));     /* a new alarm opens the panel again */
    sync();render();                                         /* sync first: it sets up the sound the hint is about */
  };
  /* System Settings > Notification sounds > Hardware alarm > Test sound: about 6 s of the alarm, started by that
     click (so the browser allows it); a second press stops it */
  let tester=null,testStop=null;
  update.test=()=>{
    const src=document.body.dataset.alarmSound;if(!src)return;
    if(tester&&!tester.paused){tester.pause();clearTimeout(testStop);return}
    tester=tester||new Audio(src);tester.currentTime=0;tester.volume=.9;
    tester.play().then(()=>{clearTimeout(testStop);testStop=setTimeout(()=>tester.pause(),6000)}).catch(()=>{});
  };
  return update;
})();
