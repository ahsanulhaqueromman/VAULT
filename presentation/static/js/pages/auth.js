/* VAULT sign-in and first-run setup. The network illustration is decorative. */
const form = document.getElementById('loginForm');
const user = document.getElementById('username');
const pwd = document.getElementById('password');
const statusEl = document.getElementById('status');
const btn = document.getElementById('submitBtn');
const btnLabel = btn.querySelector('.label');
const motionPreference = matchMedia('(prefers-reduced-motion: reduce)');
let reduceMotion = motionPreference.matches;


(function networkScene(){
  const canvas = document.getElementById('scene');
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  // Simplified Bangladesh outline (lon, lat)
  const BD = [[88.3,26.4],[88.5,26.62],[88.75,26.3],[89.1,26.0],[89.6,26.05],[89.85,25.95],[89.85,25.3],
    [90.4,25.15],[91.0,25.2],[91.6,25.15],[92.05,25.1],[92.45,24.9],[92.25,24.5],[91.9,24.3],[91.6,24.1],
    [91.35,24.1],[91.2,23.7],[91.15,23.45],[91.3,23.1],[91.6,22.95],[91.8,23.4],[92.05,23.65],[92.25,23.5],
    [92.35,22.9],[92.6,22.15],[92.6,21.4],[92.3,20.7],[92.05,21.15],[91.9,21.6],[91.8,22.2],[91.5,22.5],
    [91.0,22.8],[90.6,22.55],[90.4,21.9],[89.9,21.9],[89.4,21.8],[89.0,21.7],[89.05,22.1],[88.95,22.6],
    [88.75,23.2],[88.55,23.6],[88.7,24.2],[88.1,24.5],[88.0,24.75],[88.45,25.2],[88.6,25.5],[88.1,25.8]];
  const CITIES = [[90.4,23.8,1],[91.8,22.35],[88.6,24.37],[89.55,22.8],[91.87,24.9],[89.25,25.75],[90.35,22.7],[90.4,24.75]];

  // Draw in a fixed coordinate system, independent of screen density.
  const project = ([lon,lat]) => [(lon-90.3)*83,(23.65-lat)*73-24];
  const sites = CITIES.map(project);
  const [hx,hy] = sites[0];
  const tau = Math.PI*2;
  const plate = document.createElement('canvas');
  const ink = plate.getContext('2d');
  let frame, scale, last = -Infinity;

  function ring(c,x,y,r,color,width=1,aspect=1,start=0,end=tau){
    c.beginPath();
    c.ellipse(x,y,r,r*aspect,0,start,end);
    c.strokeStyle=color;
    c.lineWidth=width;
    c.stroke();
  }

  function glow(c,x,y,r,color){
    const g=c.createRadialGradient(x,y,0,x,y,r);
    g.addColorStop(0,color);
    g.addColorStop(1,'transparent');
    c.fillStyle=g;
    c.fillRect(x-r,y-r,2*r,2*r);
  }

  // Cache the relief, dot mesh and route underlay. Only signals move per frame.
  function buildMap(){
    plate.width=plate.height=Math.ceil(560*scale);
    ink.setTransform(scale,0,0,scale,plate.width/2,plate.height/2);
    const land=new Path2D();
    BD.map(project).forEach(([x,y],i)=>i ? land.lineTo(x,y) : land.moveTo(x,y));
    land.closePath();
    ink.lineJoin='round';
    ink.save();
    ink.shadowColor='#167bff';
    ink.shadowBlur=14*scale;
    ink.strokeStyle='#2866ff';
    for(let i=10;i>0;i-=2){
      ink.save();
      ink.translate(0,i);
      ink.stroke(land);
      ink.restore();
    }
    ink.restore();
    const fill=ink.createLinearGradient(-80,-210,100,170);
    fill.addColorStop(0,'#107197');
    fill.addColorStop(.54,'#104592');
    fill.addColorStop(1,'#232b86');
    ink.fillStyle=fill;
    ink.fill(land);
    ink.save();
    ink.clip(land);
    glow(ink,hx,hy,155,'#238bff');
    ink.fillStyle='#87edff';
    for(let y=-250;y<200;y+=5){
      for(let x=-200;x<200;x+=5){
        ink.globalAlpha=.44+.24*Math.sin(x*.025+y*.04)+.16*Math.cos(x*.05-y*.017);
        ink.fillRect(x,y,2,2);
      }
    }
    ink.restore();
    ink.strokeStyle='#76eaff';
    ink.lineWidth=1.6;
    ink.stroke(land);
    sites.slice(1).forEach(([x,y])=>{
      ink.beginPath();
      ink.moveTo(hx,hy);
      ink.quadraticCurveTo((hx+x)/2+26,(hy+y)/2-67,x,y);
      ink.strokeStyle='#a2faffb0';
      ink.lineWidth=1.25;
      ink.stroke();
    });
  }

  function draw(ms){
    if(!reduceMotion) frame=requestAnimationFrame(draw);
    if(ms-last<32) return;
    last=ms;
    const t=ms/1000;
    ctx.clearRect(0,0,canvas.width,canvas.height);
    ctx.save();
    ctx.translate(canvas.width/2,canvas.height*.53);
    ctx.scale(scale,scale);
    ring(ctx,0,-26,253,'#428dff24');
    ring(ctx,0,-26,264,'#428dff38',2,1,t*.08,t*.08+1.3);
    ctx.setLineDash([1,7]);
    ring(ctx,0,-26,274,'#68bdff55',4);
    ctx.setLineDash([]);
    ctx.save();
    ctx.translate(0,212);
    ctx.scale(1,.19);
    glow(ctx,0,0,275,'#138dffbb');
    glow(ctx,0,0,128,'#57faff');
    ctx.restore();
    [110,162,185,235,284].forEach((r,i)=>{
      ring(ctx,0,212,r,'#4a99ff66',1,.19);
      const a=t*(i%2 ? -.42 : .32)+i*2;
      ring(ctx,0,212,r,'#67eaff',1.8,.19,a,a+.86);
      glow(ctx,r*Math.cos(a),212+r*.19*Math.sin(a),10,'#aaffff');
    });
    ctx.translate(0,5*Math.sin(t*1.1));
    ctx.drawImage(plate,-280,-280,560,560);
    ctx.globalCompositeOperation='lighter';
    sites.forEach(([x,y],i)=>{
      const phase=(t*.55+i*.37)%1;
      const color=i ? '#50ddff' : '#ffbd5c';
      ring(ctx,x,y,7+phase*17,color,1.2);
      glow(ctx,x,y,i ? 14 : 25,color);
      ring(ctx,x,y,i ? 3 : 5,'white',3);
      if(!i) return;
      for(let j=0;j<14;j++){
        const u=(t*(.32+i*.021)+i*.27-j*.008+1)%1;
        const bend=2*u*(1-u);
        const px=hx+(x-hx)*u+26*bend, py=hy+(y-hy)*u-67*bend;
        ctx.globalAlpha=1-j/14;
        ctx.fillStyle='#95faff';
        ctx.fillRect(px-1.4,py-1.4,2.8,2.8);
        if(!j) glow(ctx,px,py,9,'#65efff');
      }
      ctx.globalAlpha=1;
    });
    ctx.restore();
  }

  function reset(){
    cancelAnimationFrame(frame);
    if(document.hidden) return;
    const dpr=Math.min(devicePixelRatio || 1,2);
    canvas.width=Math.round(canvas.clientWidth*dpr);
    canvas.height=Math.round(canvas.clientHeight*dpr);
    scale=Math.min(canvas.width/660,canvas.height/740);
    if(!scale) return;
    buildMap();
    last=-Infinity;
    draw(reduceMotion ? 1300 : performance.now());
    canvas.classList.add('ready');
  }
  motionPreference.addEventListener('change',e=>{reduceMotion=e.matches;reset();});
  document.addEventListener('visibilitychange',reset);
  addEventListener('resize',reset);
  reset();
})();

/* show / hide password */
document.getElementById('togglePassword').addEventListener('click', e => {
  const show = pwd.type === 'password';
  pwd.type = show ? 'text' : 'password';
  e.currentTarget.setAttribute('aria-pressed', show);
  e.currentTarget.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
  pwd.focus();
});

/* caps lock warning */
const caps = document.getElementById('caps');
['keyup','keydown'].forEach(t => pwd.addEventListener(t, e => {
  if (e.getModifierState) caps.classList.toggle('on', e.getModifierState('CapsLock'));
}));
pwd.addEventListener('blur', () => caps.classList.remove('on'));

/* clear the invalid state while typing */
[user, pwd, form.elements.confirm].filter(Boolean).forEach(i => i.addEventListener('input', () => i.parentElement.classList.remove('invalid')));

/* button ripple */
btn.addEventListener('pointerdown', e => {
  if (reduceMotion) return;
  const r = btn.getBoundingClientRect(), d = Math.max(r.width, r.height);
  const s = document.createElement('span');
  s.className = 'ripple';
  s.style.width = s.style.height = d + 'px';
  s.style.left = (e.clientX - r.left - d/2) + 'px';
  s.style.top = (e.clientY - r.top - d/2) + 'px';
  btn.appendChild(s);
  s.addEventListener('animationend', () => s.remove());
});

function setStatus(msg, cls){ statusEl.textContent = msg; statusEl.className = 'status ' + (cls || ''); }
function shake(){ form.classList.remove('shake'); void form.offsetWidth; form.classList.add('shake'); }

/* the server answered with an error (wrong password, lockout): the card shakes once on load */
form.addEventListener('animationend', e => { if (e.animationName === 'shake') form.classList.remove('shake'); });

form.addEventListener('submit', e => {
  const u = user.value.trim(), p = pwd.value, confirm = form.elements.confirm;
  user.parentElement.classList.toggle('invalid', !u);
  pwd.parentElement.classList.toggle('invalid', !p);
  if (!u || !p){ e.preventDefault(); setStatus('Username and password are required.', 'err'); shake(); (u ? pwd : user).focus(); return; }
  if (confirm && confirm.value !== p){
    e.preventDefault(); confirm.parentElement.classList.add('invalid');
    setStatus('The two passwords are different. Type the same password in both fields.', 'err'); shake(); confirm.focus(); return;
  }
  if (btn.disabled){ e.preventDefault(); return; }
  btn.disabled = true; btn.classList.add('loading'); form.classList.add('busy');
  btnLabel.textContent = confirm ? 'Please wait…' : 'Signing in…';
  setStatus('', '');
});

/* Back button after signing in: the browser may show this page from its cache, still busy. Make it usable again. */
const btnText = btnLabel.textContent;
addEventListener('pageshow', e => {
  if (!e.persisted) return;
  btn.disabled = false; btn.classList.remove('loading'); form.classList.remove('busy');
  btnLabel.textContent = btnText;
});
