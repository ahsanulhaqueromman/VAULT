/* VAULT - core/helpers.js
   Shared tools used by every other file: $ / $o / esc / toast, page navigation, notification sounds,
   api() calls to the server, Bangladesh-time date helpers, the confirmation pop-up, pagination and the status pill.

   How the scripts fit together (see docs/architecture/ARCHITECTURE.md):
   - presentation/templates/base.html loads every script on every page, in a fixed order; they share one global scope,
     so a function from an earlier file can be used directly.
   - Each screen is its own URL. The server marks the open screen on <body data-page="devices">.
   - core/start.js runs the open screen's loader (PAGE_INIT), so only that screen fetches its data.
   - Page scripts bind their buttons with $o("#id"): on another screen the element is not there and
     $o() returns a detached placeholder, so the binding is harmless. */

/* ---- helpers: $ = find element, esc = make text safe for HTML, toast = small message, api = call the server ---- */
const $=s=>document.querySelector(s), esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
/* $o = an element that only exists on one screen: the element, or a detached placeholder when this is another screen */
const $o=s=>document.querySelector(s)||document.createElement("div");
/* ---- pages: which screen is open, and how to open another one ---- */
const PAGE=document.body.dataset.page||"";
const PAGE_URL=JSON.parse(document.getElementById("page-urls")?.textContent||"{}");
function showTab(key){location.href=(Object.prototype.hasOwnProperty.call(PAGE_URL,key)&&typeof PAGE_URL[key]==="string")?PAGE_URL[key]:(PAGE_URL.dashboard||"/")}      /* open a screen by its key, e.g. showTab("devices") */
function openDevice(id){location.href="/devices/"+Number(id)}                   /* one device's own backup page */
/* ---- live updates without redrawing: morph(el, html) changes ONLY the parts of `el` that differ from `html`.
   Unchanged rows, charts and inputs stay untouched (no flicker, no lost hover / focus / scroll), and a value that
   changed gets a short highlight (.upd) so the eye sees what moved. Elements marked data-morph-skip keep their
   own children (for example ping cells that devices.js updates in place). */
function morph(el,html,quiet=false){
  const t=document.createElement("template");t.innerHTML=html;
  const loading=!el._morphed&&!!el.querySelector(".sk,.card-load,.loading-block");
  const first=quiet||!el._morphed||!el.firstChild||loading;
  el._morphed=true;
  if(loading){el.replaceChildren(...t.content.childNodes);return}
  morphKids(el,t.content,first);
}
function morphKids(a,b,quiet){
  const an=[...a.childNodes],bn=[...b.childNodes];
  /* rows with data-key (a device id, a job id ...) are matched by identity, not by position: searching, filtering,
     sorting or a new entry at the top only MOVES rows, so nothing glows; only a value that really changed does */
  if(bn.some(n=>n.nodeType===1&&n.hasAttribute("data-key"))){
    const old=new Map();
    an.forEach(n=>{const k=n.nodeType===1&&n.getAttribute("data-key");if(k&&!old.has(k))old.set(k,n)});
    const out=bn.map(y=>{const k=y.nodeType===1&&y.getAttribute("data-key"),x=k&&old.get(k);
      if(x&&x.nodeName===y.nodeName){old.delete(k);morphNode(x,y,quiet);return x}return y});
    out.forEach((n,i)=>{const cur=a.childNodes[i];if(cur!==n)a.insertBefore(n,cur||null)});
    while(a.childNodes.length>out.length)a.lastChild.remove();
    return;
  }
  bn.forEach((y,i)=>{const x=an[i];if(!x)a.appendChild(y);else morphNode(x,y,quiet)});
  for(let i=bn.length;i<an.length;i++)an[i].remove();
}
function morphNode(x,y,quiet){
  if(x.nodeType!==y.nodeType||x.nodeName!==y.nodeName){x.replaceWith(y);return}
  if(x.nodeType!==1){
    if(x.nodeValue!==y.nodeValue){x.nodeValue=y.nodeValue;if(!quiet&&x.nodeType===3&&y.nodeValue.trim())flashChange(x.parentElement)}
    return;
  }
  for(const {name,value} of [...y.attributes])if(x.getAttribute(name)!==value)x.setAttribute(name,value);
  for(const {name} of [...x.attributes])if(!y.hasAttribute(name)&&!(name==="data-l"&&x.tagName==="TD"))x.removeAttribute(name);
  if(x.tagName==="INPUT"){if(x.type==="checkbox"||x.type==="radio")x.checked=y.hasAttribute("checked");else if(x!==document.activeElement)x.value=y.getAttribute("value")??""}
  if(x.hasAttribute("data-morph-skip"))return;
  morphKids(x,y,quiet);
}
function flashChange(el){
  if(!el||el.closest("svg,.pager,button,a.b,.b,.pill,.tag,[data-no-flash]"))return;      /* never glow styled controls or pager counters */
  el.classList.remove("upd");void el.offsetWidth;el.classList.add("upd");
  clearTimeout(el._upd);el._upd=setTimeout(()=>el.classList.remove("upd"),1600);
}
const setHTML=(selector,html)=>{const el=$(selector);if(el)morph(el,html);else console.warn("VAULT: missing dashboard element",selector)};
const SEEN_KEY="nb_seen_backups";
const seenSet=()=>{try{return new Set(JSON.parse(localStorage.getItem(SEEN_KEY)||"[]"))}catch(e){return new Set()}};
const isUnread=file=>!!file&&!seenSet().has(file);
function markSeen(file){
  if(!file)return;
  const s=seenSet();s.add(file);
  try{localStorage.setItem(SEEN_KEY,JSON.stringify([...s].slice(-500)))}catch(e){}
  document.querySelectorAll(".latest-blink").forEach(r=>{if(r.querySelector("[data-f]")?.dataset.f===file)r.classList.remove("latest-blink")});
}
document.addEventListener("click",e=>{const el=e.target.closest("[data-seen],[data-a='view']");if(el)markSeen(el.dataset.seen||el.dataset.f)});
/* ---- notifications: toast(message) or toast(message, {type, title, action}) ----
   type   = "success" | "error" | "warning" | "info". When it is not given it is read from the wording, so the
            existing toast(err.message) calls show as errors and "... saved" calls as successes.
   action = {label:"Open Activity Logs", run:()=>showTab("logs")}: a button inside the notification.
   Errors stay until they are closed and are announced to screen readers at once; the others fade out
   (hovering pauses them). The same message is not shown twice within a moment.
   toastNextPage(message, options) shows a notification on the next page that opens (after a redirect). */
const TOAST_KIND={
  success:{title:"Success",ms:4200,icon:'<path d="M20 6 9 17l-5-5"/>'},
  error:{title:"Action failed",ms:0,icon:'<circle cx="12" cy="12" r="9"/><path d="M12 8v5M12 16h.01"/>'},
  warning:{title:"Attention needed",ms:6500,icon:'<path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 17h.01"/>'},
  info:{title:"Notice",ms:4200,icon:'<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>'}
};
/* errors that came back from the server, so toast(err.message) is ALWAYS shown as an error, whatever its wording */
const API_ERRS=new Map();      /* message -> {status, at} */
function rememberApiError(message,status){
  API_ERRS.set(message,{status,at:Date.now()});
  if(API_ERRS.size>50)API_ERRS.delete(API_ERRS.keys().next().value);
}
function apiErrorTitle(status){
  return status===0?"Connection problem":status===401||status===403?"Not allowed":status===404?"Not found":
         status===409?"Cannot do this now":status>=500?"Server error":"Action failed";
}
function toastKind(m){
  const s=String(m||"");
  const known=API_ERRS.get(s);if(known&&Date.now()-known.at<120000)return "error";
  if(/restart failed|skipped|select at least|choose at least|already running|a backup is running|no failed devices|no devices to|not available here|wait for it/i.test(s))return "warning";
  if(/fail|error|could not|cannot|can't|unable|not found|denied|invalid|unavailable|not reachable|do not match|timed? ?out|forbidden|refused|incorrect|expired|too many|not allow|permission|missing|already exists?|(?:is|are) required|must /i.test(s))return "error";
  if(/sound (enabled|disabled)|copied|ready/i.test(s))return "info";
  return "success";
}
const TOAST_RECENT=new Map();   /* "type|message" -> time shown, to drop repeats */
function toast(m,opt={}){
  if(opt.type==="error")m=displayError(m);
  const type=TOAST_KIND[opt.type]?opt.type:toastKind(m),k=TOAST_KIND[type];
  const known=API_ERRS.get(String(m||""));
  if(!opt.title&&type==="error"&&known)opt={...opt,title:apiErrorTitle(known.status)};
  const key=type+"|"+(opt.title||"")+"|"+m,now=Date.now();
  if(now-(TOAST_RECENT.get(key)||0)<1500)return;
  TOAST_RECENT.set(key,now);if(TOAST_RECENT.size>30)TOAST_RECENT.delete(TOAST_RECENT.keys().next().value);
  let box=$("#toasts");
  if(!box){box=document.createElement("div");box.id="toasts";box.setAttribute("aria-live","polite");}
  (document.querySelector("dialog[open]")||document.body).append(box);   /* inside an open pop-up, or it would be hidden behind it */
  const el=document.createElement("div");el.className="toast "+type+(k.ms?"":" sticky");el.setAttribute("role",type==="error"?"alert":"status");
  if(k.ms)el.style.setProperty("--ms",k.ms+"ms");
  const act=opt.action&&opt.action.label?`<button type="button" class="toast-act">${esc(opt.action.label)}</button>`:"";
  el.innerHTML=`<span class="toast-ic" aria-hidden="true"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">${k.icon}</svg></span>
    <div class="toast-tx"><b>${esc(opt.title||k.title)}</b><span>${esc(m||"")}</span>${act}</div>
    <button type="button" class="toast-x" aria-label="Dismiss notification">&times;</button><i class="toast-bar" aria-hidden="true"></i>`;
  const close=()=>{if(el.classList.contains("out"))return;el.classList.add("out");setTimeout(()=>el.remove(),260)};
  el.querySelector(".toast-x").onclick=close;
  if(act)el.querySelector(".toast-act").onclick=()=>{close();try{opt.action.run()}catch(e){console.error(e)}};
  let timer=k.ms?setTimeout(close,k.ms):0;
  el.addEventListener("mouseenter",()=>{clearTimeout(timer);el.classList.add("hold")});
  el.addEventListener("mouseleave",()=>{el.classList.remove("hold");if(k.ms)timer=setTimeout(close,2000)});
  box.append(el);
  while(box.children.length>4)box.firstElementChild.remove();   /* never more than four on screen */
}
document.addEventListener("close",e=>{const box=$("#toasts");if(box&&e.target instanceof HTMLDialogElement&&e.target.contains(box))(document.querySelector("dialog[open]")||document.body).append(box)},true);
/* a notification for the next page that opens (the current one is about to be left) */
function toastNextPage(m,opt={}){try{sessionStorage.setItem("dbms_toast_next",JSON.stringify({m,opt:{type:opt.type,title:opt.title}}))}catch(e){}}
(()=>{try{const s=sessionStorage.getItem("dbms_toast_next");if(!s)return;sessionStorage.removeItem("dbms_toast_next");const {m,opt}=JSON.parse(s);setTimeout(()=>toast(m,opt),300)}catch(e){}})();
/* a section that could not load: what failed, why, and a "Try again" button that reloads the current page section */
const errorState=(what,e)=>`<div class="empty err" role="alert"><b>${esc(what)}</b><span class="why">${esc(displayError(e?.message))}</span><button type="button" class="b" data-retry>Try again</button></div>`;
document.addEventListener("click",e=>{if(e.target.closest("[data-retry]"))initPage()});
/* a button waiting for the server: setBusy(btn, true) greys it out with a small spinner (app.css .b[aria-busy]) and
   tells screen readers it is working; setBusy(btn, false) gives it back */
function setBusy(btn,on){if(!btn)return;if(on)btn.setAttribute("aria-busy","true");else btn.removeAttribute("aria-busy")}
/* the next step under an empty list: a button that presses the page's own button (`sel`). Drawn only when this
   user may use that button: a Viewer gets nothing for operator buttons (.op). It still works on phones, where the
   page's own button may be tucked into the More menu. */
const emptyAct=(label,sel)=>{const t=document.querySelector(sel);
  return t&&!t.disabled&&!(document.body.classList.contains("r-viewer")&&t.closest(".op"))?`<div class="empty-act"><button type="button" class="b p" data-empty-act="${esc(sel)}">${esc(label)}</button></div>`:""};
document.addEventListener("click",e=>{const b=e.target.closest("[data-empty-act]");if(b){const t=document.querySelector(b.dataset.emptyAct);if(t)t.click()}});   /* initPage(): core/start.js */
/* plain-language text for server answers that came without their own message */
const HTTP_TEXT={
  400:"The request was not accepted. Check the values you entered and try again.",
  403:"You do not have permission to do this. Ask an administrator if you need access.",
  404:"The item was not found. It may have been deleted or renamed; refresh the page.",
  409:"This conflicts with work that is already in progress. Wait for it to finish and try again.",
  413:"The upload is too large for the server.",
  429:"Too many requests in a short time. Wait a moment and try again.",
  500:"The server could not complete the request. Try again or contact your administrator.",
  502:"The server is not answering (bad gateway). Check that the service is running.",
  503:"This service is temporarily unavailable. Check that the database and services are running, then try again.",
  504:"The server took too long to answer. Try again in a moment."
};

// Limit cleanup to status messages. Device configurations, diffs and session records are verbatim.
function displayError(message,fallback="Something went wrong. Please try again."){
  if(typeof message!=="string"||!message.trim()||
     /Traceback \(most recent call last\)|^\s*(?:<!doctype html|<html\b|Internal Server Error|Cannot read properties of|Unexpected token |TypeError:|SyntaxError:)/i.test(message))return fallback;
  return message;
}
function backupMessage(message){
  return displayError(message,"Backup details unavailable.")
    .replace(/\s*(?:Try DBMS_SSH_TIMEOUT|\(Wait longer with DBMS_COMMAND_IDLE_SECONDS|Raise DBMS_COMMAND_TIMEOUT|Installed paramiko .*?Run:|If expected, delete this device's file in data\/hostkeys\/).*$/is,"")
    .replace(/\s*\[[^\]]*\]$/,match=>message.startsWith("SSH connection failed:")?"":match);
}

/* ---- notification sounds: short tones made with the Web Audio API (no audio files to download).
   Played when a backup finishes, when something is deleted, added or saved. The side menu has an on/off button; the choice is kept in the browser. ---- */
const sfx=(()=>{
  let ctx=null,on=true;
  const defaults={backup:true,delete:true,add:true,system:true,device:true};
  let prefs={...defaults};
  try{on=localStorage.getItem("nb_sound")!=="0";prefs={...defaults,...JSON.parse(localStorage.getItem("nb_sound_prefs")||"{}")}}catch(e){}
  const AC=window.AudioContext||window.webkitAudioContext;
  let out=null;
  const engine=()=>{
    if(!AC)return null;
    if(!ctx){ctx=new AC();
      /* one quiet output for every sound: a gentle low-pass takes off the harsh top, a soft limiter keeps chords from peaking */
      const lp=ctx.createBiquadFilter(),lim=ctx.createDynamicsCompressor();
      lp.type="lowpass";lp.frequency.value=5200;lp.Q.value=.5;
      lim.threshold.value=-14;lim.knee.value=12;lim.ratio.value=4;lim.attack.value=.003;lim.release.value=.2;
      out=ctx.createGain();out.gain.value=.7;out.connect(lp);lp.connect(lim);lim.connect(ctx.destination)}
    if(ctx.state==="suspended")ctx.resume();return ctx};
  ["pointerdown","keydown"].forEach(ev=>addEventListener(ev,engine,{once:true,passive:true}));   /* browsers allow sound only after a first click or tap */
  /* a short struck tone (soft mallet / glass): a pure fundamental plus a faint, faster-fading overtone, quick attack
     and a natural exponential decay; no pitch slides, so it sounds like a system chime rather than a game effect */
  function tone(c,f,t,d,v=.18){
    for(const [mul,amp,len] of [[1,1,1],[2.76,.09,.35],[5.4,.03,.18]]){   /* overtones a little off whole multiples: bell-like */
      const osc=c.createOscillator(),g=c.createGain(),end=t+d*len;
      osc.type="sine";osc.frequency.setValueAtTime(f*mul,t);
      g.gain.setValueAtTime(.0001,t);g.gain.exponentialRampToValueAtTime(v*amp,t+.006);g.gain.exponentialRampToValueAtTime(.0001,end);
      osc.connect(g);g.connect(out);osc.start(t);osc.stop(end+.02);
    }
  }
  const at=c=>c.currentTime+.02;
  const sounds={
    done :c=>{const t=at(c);tone(c,783.99,t,.55,.16);tone(c,1046.5,t+.11,.8,.15)},     /* backup finished: two-note rising chime (G5, C6) */
    ok   :c=>{tone(c,1174.66,at(c),.32,.16)},                                           /* saved / updated: one light tap (D6) */
    add  :c=>{const t=at(c);tone(c,880,t,.3,.12);tone(c,1318.51,t+.075,.42,.11)},      /* added: quick rising pair (A5, E6) */
    del  :c=>{const t=at(c);tone(c,587.33,t,.3,.13);tone(c,440,t+.08,.42,.12)},        /* deleted: quick falling pair (D5, A4) */
    warn :c=>{const t=at(c);tone(c,698.46,t,.4,.14);tone(c,698.46,t+.16,.55,.12)},     /* finished with some failures: two even notes (F5) */
    error:c=>{const t=at(c);tone(c,466.16,t,.45,.16);tone(c,349.23,t+.15,.7,.15)},     /* failed: lower falling pair (A#4, F4) */
    down :c=>{const t=at(c);tone(c,880,t,.24,.18);tone(c,698.46,t+.14,.26,.18);tone(c,523.25,t+.28,.48,.18)},   /* device offline: 3-note alert */
    up   :c=>{const t=at(c);tone(c,523.25,t,.24,.14);tone(c,659.25,t+.10,.26,.14);tone(c,783.99,t+.20,.45,.15)}, /* device recovered: rising triad */
    about:c=>{const t=at(c);                                                         /* about card: a deep low hit with a shimmer on top, like a film studio logo */
      const hit=c.createOscillator(),hg=c.createGain();hit.type="sine";              /* low hit: a sine that drops from 90 Hz to 38 Hz */
      hit.frequency.setValueAtTime(90,t);hit.frequency.exponentialRampToValueAtTime(38,t+.9);
      hg.gain.setValueAtTime(.0001,t);hg.gain.exponentialRampToValueAtTime(.6,t+.01);hg.gain.exponentialRampToValueAtTime(.0001,t+.9);
      hit.connect(hg);hg.connect(out);hit.start(t);hit.stop(t+.95);
      const len=Math.ceil(c.sampleRate*.9),buf=c.createBuffer(1,len,c.sampleRate),ch=buf.getChannelData(0);   /* shimmer: soft high noise */
      for(let i=0;i<len;i++)ch[i]=Math.random()*2-1;
      const ns=c.createBufferSource(),hp=c.createBiquadFilter(),ng=c.createGain();ns.buffer=buf;hp.type="highpass";hp.frequency.value=4000;
      ng.gain.setValueAtTime(.0001,t);ng.gain.exponentialRampToValueAtTime(.05,t+.5);ng.gain.exponentialRampToValueAtTime(.0001,t+.9);
      ns.connect(hp);hp.connect(ng);ng.connect(out);ns.start(t);ns.stop(t+.9);
      const bus=c.createGain(),lp=c.createBiquadFilter();lp.type="lowpass";lp.Q.value=.7;   /* chord swell (C2 C3 G3 E4 G4) that opens up */
      lp.frequency.setValueAtTime(400,t);lp.frequency.exponentialRampToValueAtTime(2000,t+.85);lp.frequency.exponentialRampToValueAtTime(1100,t+2.6);
      bus.gain.setValueAtTime(.0001,t);bus.gain.exponentialRampToValueAtTime(.08,t+.6);bus.gain.exponentialRampToValueAtTime(.0001,t+2.6);
      bus.connect(lp);lp.connect(out);
      for(const f of [65.41,130.81,196,329.63,392])for(const det of [-5,5]){
        const o=c.createOscillator(),g=c.createGain();o.type=f<200?"sine":"triangle";o.frequency.value=f;o.detune.value=det;
        g.gain.value=f<200?.5:.28;o.connect(g);g.connect(bus);o.start(t);o.stop(t+2.7)}
      tone(c,1567.98,t+.5,1.6,.04)}                                                    /* a quiet high G6 on top */
  };
  return{
    sounds,
    get on(){return on},
    set(v){on=!!v;try{localStorage.setItem("nb_sound",on?"1":"0")}catch(e){}},
    get prefs(){return {...prefs}},
    setPref(group,value){prefs[group]=!!value;try{localStorage.setItem("nb_sound_prefs",JSON.stringify(prefs))}catch(e){}},
    play(kind){const group=({done:"backup",warn:"backup",error:"backup",del:"delete",add:"add",ok:"system",down:"device",up:"device"})[kind]||"system";if(!on||!prefs[group]||!sounds[kind])return;try{const c=engine();if(c)sounds[kind](c)}catch(e){}}
  };
})();
let manualJob=false;   /* true while a backup started from this page is running (so the dashboard does not play a second sound) */
/* Django CSRF: every request sends the token from the csrftoken cookie in the X-CSRFToken header */
const csrfToken=()=>(document.cookie.match(/(?:^|; )csrftoken=([^;]+)/)||[])[1]||"";
const headers=(json)=>({"X-CSRFToken":csrfToken(),...(json?{"Content-Type":"application/json"}:{})});
async function api(u,o){
  let r;
  /* 429 (nginx: too many requests from this address): a read is asked again after a short wait, twice at most,
     so a quick refresh or several screens open at once do not end in an error */
  for(let tries=0;;tries++){
    try{r=await fetch(u,{...(o||{}),headers:headers(o&&o.body)})}
    catch(e){const m="Cannot reach the server. Check your network connection and that the service is running.";rememberApiError(m,0);throw Object.assign(new Error(m),{status:0})}
    if(r.status!==429||tries>=2||(o&&o.method&&o.method!=="GET"))break;
    await new Promise(ok=>setTimeout(ok,(Number(r.headers.get("Retry-After"))||1+tries)*1000+Math.random()*500));
  }
  if(r.status===401){location.href="/login?next="+encodeURIComponent(location.pathname);return new Promise(()=>{})}   /* session ended: come back here after signing in */
  if(!r.ok){
    let m="",field="";try{const j=await r.json();m=j.error;field=typeof j.field==="string"?j.field:""}catch(e){}
    /* make short server messages self-explanatory */
    if(r.status===403&&/role does not allow/i.test(m||""))m="Your role does not allow this action. Ask an administrator if you need it.";
    m=displayError(m,HTTP_TEXT[r.status]||"The request could not be completed. Please try again.");
    rememberApiError(m,r.status);
    throw Object.assign(new Error(m),{status:r.status,field});
  }
  const ct=r.headers.get("content-type")||"";
  const invalid="The server returned an unexpected response. Please refresh the page.";
  if(ct.includes("text/html"))throw new Error(invalid);
  if(!ct.includes("json"))return r.text();
  try{return await r.json()}catch{throw new Error(invalid)}
}
const J=(m,b)=>({method:m,body:JSON.stringify(b)});
/* ---- Form validation, the same on every form marked data-validate ----
   The browser's own bubbles are turned off (novalidate). On submit every field is checked; a problem is shown
   under its field in plain words (red border, aria-invalid, message linked with aria-describedby) and the first
   bad field gets the focus. Typing in a field clears its message. An error from the server is shown the same
   way: under the field it names (err.field), otherwise as an alert at the top of the form. */
let FIELD_ERR_SEQ=0;
function fieldName(el){
  if(el.dataset.label)return el.dataset.label;
  const lab=el.closest("label")||(el.id&&document.querySelector(`label[for="${el.id}"]`));
  let t=lab?[...lab.childNodes].filter(n=>n.nodeType===3).map(n=>n.textContent).join(" "):(el.getAttribute("aria-label")||el.name||"This field");
  t=t.replace(/\s+/g," ").split(/ [—–-] | \(/)[0].trim();
  return t||"This field";
}
function fieldProblem(el){
  const v=el.validity,n=fieldName(el),len=typeof el.value==="string"?el.value.length:0;
  /* the browser checks min/max length only after typing; a pasted or filled-in value is checked here too */
  if(len&&el.minLength>0&&len<el.minLength&&!v.valueMissing)return `${n} needs at least ${el.minLength} characters (now ${len}).`;
  if(el.maxLength>0&&len>el.maxLength)return `${n} can be at most ${el.maxLength} characters.`;
  if(v.valid)return "";
  if(v.valueMissing)return el.tagName==="SELECT"||el.type==="checkbox"||el.type==="radio"?`Choose ${n.toLowerCase()}.`:`${n} is required.`;
  if(v.patternMismatch||v.typeMismatch)return el.dataset.msg||`${n} is not in the expected format.`;
  if(v.tooShort)return `${n} needs at least ${el.minLength} characters (now ${el.value.length}).`;
  if(v.tooLong)return `${n} can be at most ${el.maxLength} characters.`;
  if(v.badInput)return `${n} must be a number.`;
  if(v.rangeUnderflow||v.rangeOverflow)return el.min&&el.max?`${n} must be between ${el.min} and ${el.max}.`:v.rangeUnderflow?`${n} must be at least ${el.min}.`:`${n} can be at most ${el.max}.`;
  if(v.stepMismatch)return `${n} must be a whole number.`;
  return el.validationMessage||`${n} is not valid.`;
}
function fieldErrHost(el){return el.closest(".pwwrap,.combo,.mpick")||el}
function setFieldError(el,msg){
  clearFieldError(el);
  el.classList.add("is-invalid");el.setAttribute("aria-invalid","true");
  const s=document.createElement("small");s.className="field-err";s.id="fe"+(++FIELD_ERR_SEQ);s.setAttribute("role","alert");
  s.innerHTML='<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M12 8v4M12 16h.01"/></svg><span></span>';
  msg=String(msg||"").trim();s.lastChild.textContent=/[.!?)]$/.test(msg)?msg:msg+".";   /* one style: a full sentence */
  fieldErrHost(el).after(s);
  el.dataset.errId=s.id;
  el.setAttribute("aria-describedby",[el.getAttribute("aria-describedby"),s.id].filter(Boolean).join(" "));
}
function clearFieldError(el){
  if(!el.dataset.errId)return;
  const id=el.dataset.errId;document.getElementById(id)?.remove();delete el.dataset.errId;
  el.classList.remove("is-invalid");el.removeAttribute("aria-invalid");
  const rest=(el.getAttribute("aria-describedby")||"").split(" ").filter(x=>x&&x!==id).join(" ");
  rest?el.setAttribute("aria-describedby",rest):el.removeAttribute("aria-describedby");
}
function formAlert(form,msg){
  let a=form.querySelector(":scope>.form-alert");
  if(!msg){a&&a.remove();return}
  if(!a){a=document.createElement("div");a.className="form-alert";a.setAttribute("role","alert");
    a.innerHTML='<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M12 8v4M12 16h.01"/></svg><span></span>';
    form.prepend(a)}
  a.lastChild.textContent=msg;
}
function clearFormErrors(form){form.querySelectorAll("[data-err-id]").forEach(clearFieldError);formAlert(form,"")}
/* the controls that are shown: hidden sections (a field for another mode) are not checked */
const shownControls=form=>[...form.elements].filter(el=>el.willValidate&&!el.closest("[hidden]")&&el.getClientRects().length);
function validateForm(form){
  clearFormErrors(form);
  let first=null;
  for(const el of shownControls(form)){
    if(typeof el.value==="string"&&el.type!=="password"&&el.tagName!=="SELECT"&&el.value!==el.value.trim()&&!el.value.trim())el.value="";   /* only spaces = empty */
    const m=fieldProblem(el);
    if(m){setFieldError(el,m);first=first||el}
  }
  if(first){first.focus({preventScroll:true});first.scrollIntoView({block:"nearest",behavior:matchMedia("(prefers-reduced-motion: reduce)").matches?"auto":"smooth"});sfx?.play?.("warn")}
  return !first;
}
/* Show an error from api() on its form. `alias` maps a server field name to the form's name ({new:"newpw"}).
   Returns true when it was shown under a field. */
function formError(form,err,alias={}){
  const name=err&&err.field?(alias[err.field]||err.field):"",el=name&&form.elements[name];
  const target=el&&(el.length&&!el.tagName?el[0]:el);
  if(target&&target.getClientRects().length){
    formAlert(form,"");setFieldError(target,err.message);target.focus({preventScroll:true});target.scrollIntoView({block:"nearest",behavior:matchMedia("(prefers-reduced-motion: reduce)").matches?"auto":"smooth"});
    return true;
  }
  formAlert(form,err&&err.message||"Something went wrong. Please try again.");
  const box=form.querySelector(":scope>.form-alert"),sc=form.closest("dialog");
  if(sc&&box)sc.scrollTop=0;else box?.scrollIntoView({block:"nearest"});
  return false;
}
/* wire every form[data-validate]: no browser bubbles, check before the page's own submit handler runs */
(()=>{
  const ready=()=>document.querySelectorAll("form[data-validate]").forEach(f=>f.noValidate=true);
  document.readyState==="loading"?document.addEventListener("DOMContentLoaded",ready):ready();
  document.addEventListener("submit",e=>{
    const f=e.target;if(!(f instanceof HTMLFormElement)||!f.hasAttribute("data-validate"))return;
    if(!validateForm(f)){e.preventDefault();e.stopImmediatePropagation()}
  },true);
  const clear=e=>{const el=e.target;if(el&&el.dataset&&el.dataset.errId){clearFieldError(el)}
    const f=el&&el.form;if(f&&f.hasAttribute("data-validate")&&!f.querySelector("[data-err-id]"))formAlert(f,"")};
  document.addEventListener("input",clear,true);document.addEventListener("change",clear,true);
  /* a pop-up opened again starts clean */
  document.addEventListener("close",e=>{if(e.target.tagName==="DIALOG")e.target.querySelectorAll("form[data-validate]").forEach(clearFormErrors)},true);
})();
/* one CSV cell, safe to open in Excel: quoted, and a leading = + - @ (or tab / CR) is neutralised so a
   device name or log message can never run as a formula ("CSV injection") */
const csvCell=v=>{let s=String(v??"");if(/^[=+\-@\t\r]/.test(s))s="'"+s;return '"'+s.replace(/"/g,'""')+'"'};
/* All timestamps returned by the server are Bangladesh-local wall time (Asia/Dhaka).
   Parse them explicitly as UTC+06:00 so browser/host time-zone settings cannot shift them. */
function parseBdDate(s){
  const m=String(s||"").match(/^(\d{4})-(\d{2})-(\d{2})(?:[ T](\d{2}):(\d{2})(?::(\d{2}))?)?/);
  if(!m)return null;
  return new Date(Date.UTC(+m[1],+m[2]-1,+m[3],(+m[4]||0)-6,+m[5]||0,+m[6]||0));
}
function bdDateKey(d){
  const parts=new Intl.DateTimeFormat("en-CA",{timeZone:"Asia/Dhaka",year:"numeric",month:"2-digit",day:"2-digit"}).formatToParts(d);
  const v=Object.fromEntries(parts.map(p=>[p.type,p.value]));return `${v.year}-${v.month}-${v.day}`;
}
function bdClock(s,seconds=false){
  const m=String(s||"").match(/[ T](\d{2}):(\d{2})(?::(\d{2}))?/);if(!m)return String(s||"");
  const h=+m[1],ampm=h>=12?"PM":"AM",h12=h%12||12;
  return `${String(h12).padStart(2,"0")}:${m[2]}${seconds&&m[3]?":"+m[3]:""} ${ampm}`;
}
function fmtBdDateTime(s,seconds=false){
  const m=String(s||"").match(/^(\d{4})-(\d{2})-(\d{2})/);if(!m)return String(s||"");
  const d=new Date(Date.UTC(+m[1],+m[2]-1,+m[3]));
  const date=d.toLocaleDateString("en-GB",{timeZone:"UTC",day:"2-digit",month:"short",year:"numeric"});
  return `${date}, ${bdClock(s,seconds)}`;
}
function format12hTime(value){
  const m=String(value||"").match(/^(\d{2}):(\d{2})$/);if(!m)return value||"";
  const h=+m[1];return `${String(h%12||12).padStart(2,"0")}:${m[2]} ${h>=12?"PM":"AM"}`;
}
function parse12hTime(value){
  const m=String(value||"").trim().match(/^(0?[1-9]|1[0-2]):([0-5]\d)\s*(AM|PM)$/i);
  if(!m)throw new Error("Enter the run time as 02:00 AM or 02:00 PM (Bangladesh time).");
  let h=+m[1]%12;if(m[3].toUpperCase()==="PM")h+=12;return `${String(h).padStart(2,"0")}:${m[2]}`;
}
/* ---- confirmation pop-up: replaces the browser's plain confirm() box.
   confirmAction({title,message,detail,confirm,danger,typed,run}) resolves true when the action was confirmed AND `run` succeeded.
   While `run` works the buttons are locked (no double clicks); if it fails the error shows inside the pop-up and it stays open.
   `typed` makes the person type that word first. Every dangerous (delete) action now defaults to typing DELETE. ---- */
const cfm=$("#cfm");let cfmEnd=null,cfmBusy=false;
/* warn:true (with danger:false) = a step back that can be undone, such as Deactivate: amber icon and button,
   kept apart from the red of Delete and the blue of an everyday action */
function confirmAction({title,message,detail="",confirm:label="Delete",danger=true,warn=false,typed:typedIn="",run}){
  const typed=typedIn||(danger?"DELETE":"");   /* every delete must be confirmed by typing DELETE */
  return new Promise(res=>{
    const yes=$("#cfmYes"),no=$("#cfmNo"),err=$("#cfmE"),ty=$("#cfmTy");
    $("#cfmT").textContent=title;$("#cfmM").textContent=message;
    $("#cfmX").textContent=detail;$("#cfmX").hidden=!detail;
    err.hidden=true;err.textContent="";ty.value="";$("#cfmTyL").hidden=!typed;$("#cfmTyT").textContent=typed?`Type ${typed} to confirm`:"";
    const amber=warn&&!danger;
    cfm.classList.toggle("safe",!danger&&!amber);cfm.classList.toggle("warn",amber);
    const ready=()=>{yes.disabled=cfmBusy||(!!typed&&ty.value.trim()!==typed)};
    yes.className="b "+(danger?"dg":amber?"wn":"p");yes.textContent=label;no.disabled=false;cfmBusy=false;ready();
    ty.oninput=ready;
    const end=ok=>{cfmEnd=null;cfmBusy=false;if(cfm.open)cfm.close();res(ok)};
    cfmEnd=end;
    no.onclick=()=>{if(!cfmBusy)end(false)};
    yes.onclick=async()=>{
      if(cfmBusy||yes.disabled)return;
      cfmBusy=true;yes.disabled=no.disabled=true;yes.textContent="Working…";err.hidden=true;
      try{if(run)await run();end(true)}
      catch(e){sfx.play("error");cfmBusy=false;no.disabled=false;yes.textContent=label;ready();err.textContent=e&&e.message||"Something went wrong. Please try again.";err.hidden=false}
    };
    cfm.showModal();(typed?ty:no).focus();   /* Cancel has the focus: Enter never deletes by accident */
  });
}
/* A pause or resume is a deliberate state change, not an accidental menu click. */
async function confirmBackupToggle(device,enabled){
  const action=enabled?"Resume":"Pause";let saved;
  const ok=await confirmAction({
    title:action+" configuration backups?",
    message:enabled?"Configuration backups will be enabled again and a new collection may start or queue.":"New configuration backups will be paused. An already-running SSH collection may finish.",
    detail:(device.name?device.name+" · ":"")+device.ip+". Saved backups and SNMP monitoring are unchanged.",
    typed:action.toUpperCase(),confirm:action+" backups",danger:false,warn:!enabled,
    run:async()=>{saved=await api("/api/devices/"+device.id+"/backup-enabled",J("POST",{enabled}))}
  });
  return ok?saved:null;
}
cfm.addEventListener("cancel",e=>{if(cfmBusy)e.preventDefault()});                  /* Esc is ignored while working */
cfm.addEventListener("close",()=>{if(cfmEnd)cfmEnd(false)});                         /* Esc = Cancel */
cfm.addEventListener("click",e=>{if(e.target===cfm&&!cfmBusy)cfm.close()});          /* click on the dark area = Cancel */
/* 20000 -> "20,000"; a count over a total -> "10,061 / 20,000" with the total small, so a tile never wraps */
const fmtNum=n=>Number(n||0).toLocaleString("en-US");
const ofTotal=(n,total)=>`${fmtNum(n)}<span class="of"> / ${fmtNum(total)}</span>`;

/* Shared by Device Inventory and Live Port Status. */
const nextSort=(sort,k)=>({k,dir:sort.k===k?-sort.dir:1});
const sortDirection=(sort,k)=>sort.k===k?(sort.dir>0?"ascending":"descending"):"none";
function sortHeading(sort,k,label,cls=""){
  const direction=sortDirection(sort,k);
  return `<th scope="col" class="sortable${cls?" "+cls:""}" data-sort="${k}" aria-sort="${direction}">
    <button type="button" class="th-sort" title="Sort by ${label}, ${direction==="ascending"?"descending":"ascending"}">${label}</button></th>`;
}

/* ---- pagination for the Devices, Backups and Logs lists ----
   Each list has its own current page AND its own rows-per-page choice (10, 50 or 100), remembered in this browser. */
const PAGE_SIZES=[10,50,100],PAGES={devices:1,backups:1,logs:1,audit:1,radUsers:1,radNas:1,radLogins:1,reports:1,signins:1,jobs:1,retry:1,rackSites:1,rackEquip:1,rackCap:1,snmpPorts:1,snmpUnpolled:1},SIZES={};
// Chrome focuses an option as its in-page picker opens. Wait for :open
// layout before making room below the select for mouse and keyboard users.
document.addEventListener("focusin",event=>{
  if(!event.target.matches(".pager select option") || !CSS.supports("selector(select:open)"))return;
  const pager=event.target.closest(".pager");
  requestAnimationFrame(()=>{
    if(pager.querySelector("select:open"))pager.scrollIntoView({block:"nearest",behavior:"instant"});
  });
});
for(const k of Object.keys(PAGES)){let v=0;try{v=+localStorage.getItem("dbms_page_size_"+k)}catch(e){}SIZES[k]=PAGE_SIZES.includes(v)?v:10}
/* the pager bar for list `key` at page `page` of `pages` ({total} rows, {size} per page); also used by lists the
   server pages itself (Device Inventory). Always shown when there is something to list, so "Rows per page"
   (10 / 50 / 100) is always available. */
function pagerBar(key,{page:p,pages,total,size},{sizes=PAGE_SIZES,showSize=true}={}){
  if(!total)return "";
  const from=(p-1)*size;
  return `<div class="pager" data-pager="${key}">
    <span class="pg-info">Showing ${fmtNum(from+1)}&ndash;${fmtNum(Math.min(from+size,total))} of ${fmtNum(total)}</span><span class="sp"></span>
    ${showSize?`<label class="pg-size"><span>Rows per page</span><select aria-label="Rows per page">${sizes.map(n=>`<option${n===size?" selected":""}>${n}</option>`).join("")}</select></label>`:""}
    <button type="button" class="b" data-pg="${p-1}"${p<=1?" disabled":""}>Previous</button>
    <span class="pg-num">Page ${fmtNum(p)} of ${fmtNum(pages)}</span>
    <button type="button" class="b" data-pg="${p+1}"${p>=pages?" disabled":""}>Next</button></div>`;
}
function pageParams(key, extra={}){
  return new URLSearchParams({page:PAGES[key],size:SIZES[key],...extra});
}
function serverBar(key,meta){
  if(!meta)return "";
  PAGES[key]=meta.page;
  return pagerBar(key,meta);
}
const REDRAW={devices:()=>renderDevices(),backups:()=>loadBackups(),logs:()=>fetchLogs(),audit:()=>loadAudit(),radUsers:()=>loadRadUsers(),radNas:()=>loadRadNas(),radLogins:()=>loadRadAudit(),reports:()=>loadReport(),signins:()=>loadSignins(),jobs:()=>loadJobs(),retry:()=>loadJobs(),rackSites:()=>window.renderRackSubpage&&window.renderRackSubpage(),rackEquip:()=>window.renderRackSubpage&&window.renderRackSubpage(),rackCap:()=>window.renderRackSubpage&&window.renderRackSubpage(),snmpUnpolled:()=>renderUnpolled(),snmpPorts:()=>window.updateSnmpPortsTable&&window.updateSnmpPortsTable()};
/* after a page change the new page starts at the top of its list: when the list's top has scrolled out of
   sight (the pager sits under it), bring it back below the sticky header */
function pagerTop(key){
  const list=document.querySelector(`.pager[data-pager="${key}"]`)?.parentElement;if(!list)return;
  const top=list.getBoundingClientRect().top,head=(document.querySelector(".appbar")?.offsetHeight||64)+12;
  if(top<head)window.scrollBy({top:top-head,behavior:matchMedia("(prefers-reduced-motion: reduce)").matches?"auto":"smooth"});
}
/* data-pg (not data-go: pages use data-go for their own links, e.g. Session Log, and a click must not do both) */
document.addEventListener("click",e=>{
  const b=e.target.closest(".pager [data-pg]");if(!b||b.disabled||!REDRAW[b.closest(".pager").dataset.pager])return;
  e.stopPropagation();
  const key=b.closest(".pager").dataset.pager;PAGES[key]=+b.dataset.pg;REDRAW[key]();pagerTop(key);
},true);
document.addEventListener("change",e=>{
  if(!e.target.matches(".pager select"))return;
  const key=e.target.closest(".pager").dataset.pager;if(!REDRAW[key])return;
  SIZES[key]=+e.target.value;try{localStorage.setItem("dbms_page_size_"+key,SIZES[key])}catch(err){}
  PAGES[key]=1;REDRAW[key]();pagerTop(key);
});

/* status text and pill for the "Status" column */
const LABEL={SUCCESS:"Saved",UNCHANGED:"Unchanged",FAILED:"Failed"};
const pill=s=>`<span class="pill ${esc(s||"")}">${LABEL[s]||"Not run"}</span>`;

/* Period picker of the log pages (Authentication Audit, Session Log): a <select> of recent windows plus
   "Custom dates…", which shows a From and a To date. periodQuery() gives the query for the API
   (?hours= or ?from=&to=, core/period.py). */
const isoDay=d=>bdDateKey(d);
function periodQuery(sel){
  const s=$(sel);if(!s||s.value!=="custom")return {hours:(s&&s.value)||"24"};
  const w=s.parentElement.querySelector(".period-dates"),f=w.querySelector("[data-from]").value,t=w.querySelector("[data-to]").value;
  return f||t?{from:f||t,to:t||f}:{hours:"720"};
}
function periodPicker(sel,onChange){
  const s=$(sel);if(!s)return;
  const w=document.createElement("span");w.className="period-dates";w.hidden=true;
  w.innerHTML=`<label><span>From</span><input type="date" data-from aria-label="From date"></label><label><span>To</span><input type="date" data-to aria-label="To date"></label>`;
  s.after(w);
  const from=w.querySelector("[data-from]"),to=w.querySelector("[data-to]");
  s.addEventListener("change",()=>{
    const custom=s.value==="custom";w.hidden=!custom;
    if(custom){const today=new Date(),start=new Date(today.getTime()-30*864e5);
      from.max=to.max=isoDay(today);if(!to.value)to.value=isoDay(today);if(!from.value)from.value=isoDay(start);from.focus()}
    onChange();
  });
  for(const i of [from,to])i.addEventListener("change",()=>{if(from.value&&to.value&&from.value>to.value)[from.value,to.value]=[to.value,from.value];onChange()});
}

const SND_ON='<path d="M11 5 6 9H2v6h4l5 4z"/><path d="M15.5 8.5a5 5 0 0 1 0 7M19 5a10 10 0 0 1 0 14"/>',SND_OFF='<path d="M11 5 6 9H2v6h4l5 4z"/><path d="m22 9-6 6M16 9l6 6"/>';
function paintSnd(){const on=sfx.on,b=$("#sndBtn");$("#sndIc").innerHTML=on?SND_ON:SND_OFF;$("#sndTx").textContent=on?"Sound on":"Sound off";b.setAttribute("aria-pressed",on);b.title=on?"Notification sound is on (click to mute)":"Notification sound is off (click to turn on)"}
$("#sndBtn").onclick=()=>{sfx.set(!sfx.on);paintSnd();sfx.play("ok")};
paintSnd();

const THEMES=["system","light","dark"],THEME_LABEL={system:"Theme: System",light:"Theme: Light",dark:"Theme: Dark"};
function curTheme(){try{const t=localStorage.getItem("dbms_theme");return THEMES.includes(t)?t:"system"}catch(e){return "system"}}
function paintTheme(){const t=curTheme(),b=$("#themeBtn");if(!b)return;$("#themeTx").textContent=THEME_LABEL[t];if(t==="system")delete document.documentElement.dataset.theme;else document.documentElement.dataset.theme=t}
if($("#themeBtn")){$("#themeBtn").onclick=()=>{const next=THEMES[(THEMES.indexOf(curTheme())+1)%THEMES.length];try{if(next==="system")localStorage.removeItem("dbms_theme");else localStorage.setItem("dbms_theme",next)}catch(e){}paintTheme()};paintTheme()}

/* ---- row Action menus (RADIUS Users, NAS, User Management): actMenu(name, buttons) draws an "Action" button and
   keeps the row's own buttons hidden next to it. Opening it shows copies of them in one shared floating menu
   (#actMenu, outside the table so a scrolling table never cuts it off); choosing an item clicks the hidden
   original, so each page's own click handler does the work. ---- */
const actMenu=(name,items)=>`<button type="button" class="menu-btn" data-actmenu aria-haspopup="menu" aria-expanded="false" aria-label="Action for ${esc(name)}">Action <i aria-hidden="true">&#9662;</i></button><span class="act-items" hidden>${items}</span>`;
function positionActionMenu(menu,btn){
  const r=btn.getBoundingClientRect(),w=menu.offsetWidth,h=menu.offsetHeight;
  const top=r.bottom+4+h<=innerHeight-8?r.bottom+4:r.top-h-4;
  menu.style.left=Math.max(8,Math.min(r.right-w,innerWidth-w-8))+"px";
  menu.style.top=Math.max(8,Math.min(top,innerHeight-h-8))+"px";
  menu.scrollTop=0;
}
let actBox=null,actFrom=null,actAt=0;
function actClose(){if(!actBox||actBox.hidden)return;actBox.hidden=true;actFrom&&actFrom.setAttribute("aria-expanded","false");actFrom=null}
function actOpen(btn){
  if(actFrom===btn)return actClose();               /* the same button again closes it */
  actClose();
  if(!actBox){actBox=document.createElement("div");actBox.id="actMenu";actBox.setAttribute("role","menu");actBox.hidden=true;document.body.append(actBox);
    actBox.addEventListener("click",e=>{const it=e.target.closest("[data-i]");if(!it)return;
      const orig=actBox._items[+it.dataset.i],back=actFrom;actClose();back&&back.focus();orig&&orig.click()});
    actBox.addEventListener("keydown",e=>{const all=[...actBox.querySelectorAll("button")],i=all.indexOf(document.activeElement);
      if(e.key==="ArrowDown"||e.key==="ArrowUp"){e.preventDefault();all[(i+(e.key==="ArrowDown"?1:all.length-1))%all.length]?.focus()}})}
  const items=[...(btn.nextElementSibling?.querySelectorAll("button")||[])];
  actBox._items=items;
  actBox.innerHTML=items.map((b,i)=>`<button type="button" role="menuitem" data-i="${i}"${b.classList.contains("d")?' class="d"':b.classList.contains("w")?' class="w"':""}>${esc(b.textContent.trim())}</button>`).join("");
  actFrom=btn;actAt=Date.now();btn.setAttribute("aria-expanded","true");actBox.hidden=false;
  positionActionMenu(actBox,btn);
  actBox.querySelector("button")?.focus({preventScroll:true});
}
document.addEventListener("click",e=>{const b=e.target.closest("[data-actmenu]");if(b){e.stopPropagation();actOpen(b);return}
  if(!e.target.closest("#actMenu"))actClose()},true);
document.addEventListener("keydown",e=>{if(e.key==="Escape"&&actBox&&!actBox.hidden){const b=actFrom;actClose();b&&b.focus()}});
addEventListener("resize",actClose);
addEventListener("scroll",e=>{if(e.target!==actBox&&Date.now()-actAt>250)actClose()},true);
