/* VAULT - core/alarm.js
   Ringing hardware alarms: while a power supply, fan or temperature alarm is open and nobody has silenced it, every
   open screen shows a red alarm panel, beeps and flashes the tab title. It keeps ringing for whoever opens VAULT
   next, until an operator or administrator presses Silence (stored on the server, for everyone, in the audit
   trail). The alarm itself stays open in the bell and on the Dashboard until the device reports the part is fine.
   "Mute here" only stops the sound in this browser, until a new alarm comes.
   Data: the "ringing" part of GET /api/notifications (core/notifications.js polls it and calls alarmUpdate).
   Sound: a short Web Audio beep (no sound file). Browsers only allow sound after a click or key press on the
   page, so until then the panel says so. Device text comes from syslog: always escaped. */
const alarmUpdate=(()=>{
  const MUTE_KEY="vault.alarm.muted";
  const muted=()=>{try{return new Set(JSON.parse(localStorage.getItem(MUTE_KEY)||"[]"))}catch(e){return new Set()}};
  const saveMuted=s=>{try{localStorage.setItem(MUTE_KEY,JSON.stringify([...s].slice(-200)))}catch(e){}};
  let rows=[],canSilence=false,soundOn=false,ctx=null,beepTimer=null,titleTimer=null,folded=new Set(),busy=false;
  const baseTitle=document.title;

  const box=document.createElement("section");
  box.className="alarm";box.hidden=true;
  box.setAttribute("role","alert");box.setAttribute("aria-labelledby","alarmTitle");
  document.body.append(box);

  /* ---- sound ---- */
  function audio(){
    if(!ctx){
      try{ctx=new (window.AudioContext||window.webkitAudioContext)()}catch(e){return null}
      ctx.onstatechange=()=>{render();sync()};     /* sound allowed (or taken away): redraw the hint */
    }
    return ctx;
  }
  const canPlay=()=>!!ctx&&ctx.state==="running";
  /* The "high priority" alarm of monitoring equipment (IEC 60601-1-8): 3 pulses, a pause, 2 pulses
     (C5 A4 F4 … A4 F4), the whole group twice, then quiet until the next round (RING_EVERY). Each pulse is a
     rich tone (fundamental + harmonics, softened by a low-pass filter) with short fades, so it sounds urgent
     and clear on any speaker without clicking or shrieking. */
  const C5=523.25,A4=440,F4=349.23,PULSE=.17;
  const PATTERN=[[C5,0],[A4,.25],[F4,.5],[A4,1],[F4,1.25]];
  let out=null,wave=null;
  function chain(c){
    if(out)return out;
    wave=c.createPeriodicWave(new Float32Array([0,0,0,0,0,0]),new Float32Array([0,1,.62,.42,.28,.18]));
    const lp=c.createBiquadFilter();lp.type="lowpass";lp.frequency.value=2600;lp.Q.value=.6;
    const comp=c.createDynamicsCompressor();comp.threshold.value=-18;comp.ratio.value=4;
    lp.connect(comp).connect(c.destination);
    return out=lp;
  }
  function pulse(c,f,at){
    const o=c.createOscillator(),g=c.createGain();
    o.setPeriodicWave(wave);o.frequency.value=f;
    g.gain.setValueAtTime(0,at);
    g.gain.linearRampToValueAtTime(.32,at+.02);          /* soft start: no click */
    g.gain.setValueAtTime(.32,at+PULSE-.04);
    g.gain.linearRampToValueAtTime(0,at+PULSE);          /* soft end */
    o.connect(g).connect(chain(c));o.start(at);o.stop(at+PULSE+.02);
  }
  function beep(){
    const c=audio();if(!c||c.state!=="running")return;
    chain(c);
    const t=c.currentTime+.05;
    for(const group of [0,2])PATTERN.forEach(([f,d])=>pulse(c,f,t+group+d));
  }
  const RING_EVERY=7000;      /* about 3.5 s of sound, then 3.5 s quiet */
  /* the first click or key press anywhere lets the page make sound */
  function unlock(){
    const c=audio();if(!c||c.state==="running")return;
    c.resume().catch(()=>{});
  }
  ["pointerdown","keydown"].forEach(ev=>document.addEventListener(ev,unlock,{capture:true,passive:true}));

  const loud=()=>{const m=muted();return rows.filter(r=>!m.has(r.id))};

  /* start or stop the beep and the tab title */
  function sync(){
    const ring=soundOn&&loud().length>0;
    if(ring&&!beepTimer){audio();beep();beepTimer=setInterval(beep,RING_EVERY)}
    if(!ring&&beepTimer){clearInterval(beepTimer);beepTimer=null}
    if(rows.length&&!titleTimer){let on=false;titleTimer=setInterval(()=>{on=!on;document.title=on?`⚠ ALARM (${rows.length}) · VAULT`:baseTitle},1000)}
    if(!rows.length&&titleTimer){clearInterval(titleTimer);titleTimer=null;document.title=baseTitle}
  }

  /* ---- panel ---- */
  const ICON='<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 17h.01"/></svg>';
  function render(){
    if(!rows.length){box.hidden=true;box.innerHTML="";return}
    box.hidden=false;
    const ids=rows.map(r=>r.id),isFolded=ids.every(id=>folded.has(id));
    const m=muted(),quiet=loud().length===0;
    box.classList.toggle("folded",isFolded);
    if(isFolded){
      box.innerHTML=`<button class="alarm-pill" type="button" data-alarm-open>${ICON}<span><b>${rows.length} hardware alarm${rows.length===1?"":"s"}</b> ${quiet?"muted here":"ringing"}</span></button>`;
      return;
    }
    const hint=soundOn&&!quiet&&!canPlay()?`<p class="alarm-hint">Click anywhere on the page to turn the alarm sound on.</p>`:"";
    box.innerHTML=`<div class="alarm-head">${ICON}<div><h2 id="alarmTitle">Hardware alarm${rows.length===1?"":"s"}</h2>
        <p>${rows.length===1?"A device reports a hardware fault.":`${rows.length} devices report a hardware fault.`} It rings on every open VAULT screen until someone silences it.</p></div>
        <button class="alarm-fold" type="button" data-alarm-fold title="Make this panel small" aria-label="Make the alarm panel small">–</button></div>
      <ul class="alarm-list">${rows.map(r=>`<li>
        <span class="alarm-what"><b>${esc(r.label)}</b> on <b>${esc(r.name||r.device_ip)}</b>${r.name?` <span class="t">${esc(r.device_ip)}</span>`:""}
          <small>Since ${esc(fmtBdDateTime(r.first_at))}${m.has(r.id)?" · muted here":""}${r.text?` · ${esc(r.text)}`:""}</small></span>
        ${canSilence?`<button class="b alarm-silence" type="button" data-alarm-silence="${r.id}">Silence</button>`:""}</li>`).join("")}</ul>
      ${hint}
      <div class="alarm-acts">
        ${canSilence&&rows.length>1?`<button class="b p" type="button" data-alarm-silence-all>Silence all</button>`:""}
        ${quiet?"":`<button class="b" type="button" data-alarm-mute>Mute here</button>`}
        <button class="b" type="button" data-alarm-go>Open Dashboard</button>
        ${canSilence?"":`<span class="t">Only an operator or administrator can silence it for everyone.</span>`}
      </div>`;
  }

  async function silence(url){
    if(busy)return;busy=true;
    box.querySelectorAll("button").forEach(b=>b.disabled=true);
    try{await api(url,J("POST",{}))}
    catch(e){if(e.status!==404)toast("Could not silence the alarm: "+(e.message||"try again"),{type:"error"})}
    finally{busy=false;if(typeof loadNotifications==="function")loadNotifications()}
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
  /* System Settings > Hardware alarms > Test sound: one round, started by that click (so the browser allows it) */
  update.test=()=>{const c=audio();if(!c)return;(c.state==="running"?Promise.resolve():c.resume()).then(beep).catch(()=>{})};
  return update;
})();
