/* VAULT - pages/users.js
   User Management page (/users, administrators only): add, edit, disable and delete web users,
   and the sign-in history. The signed-in account itself (ME, sign out, own password) is core/account.js.
   Bindings to this page's elements use $o() (helpers.js), so they are harmless on the other pages. */

let users=[],usersSeq=0,usersLoaded=false;
const currentUserId=()=>Number(document.body.dataset.userId)||ME.id;
/* ---- users tab (admin only): add, edit, disable, delete users ---- */
const userListBusy=()=>document.querySelector("dialog[open]")||(actBox&&!actBox.hidden);
async function loadUsers(silent=false){
  const seq=++usersSeq,list=$("#userList"),warning=$("#userListWarning"),fresh=$("#userListFreshness");
  let rows;
  try{rows=await api("/api/users")}
  catch(err){
    if(seq!==usersSeq)return;
    if(!usersLoaded){list.innerHTML=errorState("Could not load the users",err)}
    else if(warning.hidden){warning.textContent="User list may be out of date. Refresh users to try again.";warning.hidden=false}
    return;
  }
  // A menu/dialog can open while a background refresh is in flight. Leave its rows and
  // action targets intact; the next scheduled or explicit refresh will pick up changes.
  if(seq!==usersSeq||userListBusy())return;
  const active=document.activeElement,focusRow=active?.closest("#userList tr[data-key]");
  const oldIndex=focusRow?[...list.querySelectorAll("tbody tr")].indexOf(focusRow):-1;
  const key=focusRow?.dataset.key;
  users=rows;usersLoaded=true;
  warning.hidden=true;warning.textContent="";
  fresh.textContent="Last refreshed "+new Intl.DateTimeFormat("en-GB",{timeZone:"Asia/Dhaka",hour:"numeric",minute:"2-digit",second:"2-digit",hour12:true}).format(new Date())+" (Dhaka time)";
  fresh.hidden=false;
  renderActiveSessions();
  const myId=currentUserId();
  morph(list,`<div class="tbl"><table><thead><tr><th>User</th><th class="ctr">Role</th><th class="ctr">Status</th><th class="ctr">Last sign-in</th><th class="ctr">Created</th><th class="acts">Action</th></tr></thead><tbody>`+
  users.map(u=>`<tr data-key="${esc(u.id)}"><td><span class="dn">${esc(u.username)}</span>${u.id===myId?' <span class="none">(you)</span>':""}${u.first?' <span class="u-main" title="The first account: it cannot be deleted, demoted or disabled">Main</span>':""}</td>
   <td class="ctr"><span class="pill ${u.role}">${ROLE_LABEL[u.role]}</span></td>
   <td class="ctr">${!u.active?'<span class="pill DOWN" title="This account is disabled and cannot sign in">Disabled</span>'
        :u.online?'<span class="pill UP" title="Browser seen in the last 5 minutes">Active</span>'
        :'<span class="pill" title="No recently seen browser session">Inactive</span>'}${u.active_sessions?.length>0?`<span class="sub">${u.active_sessions.length} session${u.active_sessions.length===1?"":"s"}</span>`:""}</td>
   <td class="when ctr" title="${esc(u.last_login_ip||"")}">${fmtWhen(u.last_login)}${u.last_login_ip?`<span class="sub">IP: ${esc(u.last_login_ip)}</span>`:""}</td><td class="when ctr">${esc((u.created||"").slice(0,10))}</td>
   <td class="acts">${actMenu(u.username,`<button class="link" type="button" data-user-history="${esc(u.username)}">Sign-in history</button><button class="link" type="button" data-user-edit="${u.id}">Edit</button>${u.id===myId||u.first?"":`<button class="link d" type="button" data-user-del="${u.id}">Delete</button>`}`)}</td></tr>`).join("")+`</tbody></table></div>`);
  if(key&&document.activeElement!==active){
    const buttons=[...list.querySelectorAll("tbody tr")];
    const next=buttons.find(row=>row.dataset.key===key)||buttons[Math.min(Math.max(0,oldIndex),buttons.length-1)];
    (next?.querySelector("[data-actmenu]")||$("#addUser")).focus({preventScroll:true});
  }
  const sel=$("#signinAccount"),keep=sel.value,options=["",...users.map(u=>u.username)];
  if(options.length!==sel.options.length||options.some((value,i)=>sel.options[i].value!==value)){
    sel.innerHTML=`<option value="">All accounts</option>`+users.map(u=>`<option value="${esc(u.username)}">${esc(u.username)}</option>`).join("");
    sel.value=users.some(u=>u.username===keep)?keep:"";
  }
  loadSignins();
}

function renderActiveSessions(){
  const accounts=users.filter(u=>u.active&&Array.isArray(u.active_sessions)&&u.active_sessions.length);
  const sessions=accounts.flatMap(u=>u.active_sessions.map(s=>({...s,user:u.username,role:u.role})));
  morph($("#activeUserKpis"),`<div class="kpi"><small>Active users</small><strong>${accounts.length}</strong><span class="d">Distinct accounts</span></div>
    <div class="kpi"><small>Active sessions</small><strong>${sessions.length}</strong><span class="d">Recently seen browsers</span></div>`);
  const list=$("#activeSessionsList");
  if(!sessions.length){list.innerHTML='<div class="empty"><b>No active sessions</b>No browsers have been seen recently.</div>';return}
  morph(list,`<div class="tbl"><table><thead><tr><th>Account</th><th>Role</th><th>IP address</th><th>Browser</th><th>Last seen</th></tr></thead><tbody>`+
    sessions.map((s,i)=>`<tr data-key="${i}"><td><strong>${esc(s.user)}</strong></td><td>${esc(ROLE_LABEL[s.role]||s.role)}</td><td class="m">${esc(s.ip||"Unknown")}</td><td>${esc(s.browser||"Unknown")}</td><td class="when">${fmtWhen(s.last_seen)}</td></tr>`).join("")+"</tbody></table></div>");
}
$o("#activeSessionsToggle").onclick=()=>{
  const b=$("#activeSessionsToggle"),list=$("#activeSessionsList");
  list.hidden=!list.hidden;
  b.setAttribute("aria-expanded",String(!list.hidden));
  b.textContent=list.hidden?"View active sessions":"Hide active sessions";
};

/* who is signed in changes by itself: refresh the list every 30 s (not while a pop-up or an Action menu is open:
   the menu's items point at the rows, and a redraw would leave them pointing at rows that are gone) */
$o("#usersRefresh").onclick=()=>loadUsers();
setInterval(()=>{if(PAGE==="users"&&!document.hidden&&!userListBusy())loadUsers(true)},30000);

/* ---- Sign-in history (User Management): who signed in, from which IP and browser; failed attempts too ---- */
let signinData=null,signinT=0,signinSeq=0;
async function loadSignins(){
  const seq=++signinSeq,p=pageParams("signins",{account:$("#signinAccount").value,result:$("#signinResult").value,q:$("#signinQ").value.trim()});
  try{const d=await api("/api/users/signins?"+p);if(seq!==signinSeq)return;signinData=d;renderSignins()}
  catch(e){if(seq===signinSeq)$("#signinList").innerHTML=errorState("Could not load the sign-in history",e)}
}
function renderSignins(){
  const d=signinData,s=d.summary;
  morph($("#signinKpis"),`<div class="kpi"><small>Sign-ins, last 24 h</small><strong>${s.signins_24h}</strong><span class="d">${s.accounts_24h} different account${s.accounts_24h===1?"":"s"}</span></div>
    <div class="kpi"><small>Failed attempts, last 24 h</small><strong class="${s.failed_24h?"r":"g"}">${s.failed_24h}</strong><span class="d">Wrong password or unknown user</span></div>
    <div class="kpi"><small>Blocked attempts, last 24 h</small><strong class="${s.blocked_24h?"r":"g"}">${s.blocked_24h??0}</strong><span class="d">Grouped repeats; totals may lag up to a minute</span></div>`);
  const IP_FIX={
    setting_off:"VAULT is recording the proxy address. Ask the server administrator to verify the trusted proxy settings.",
    header_missing:"The proxy is not forwarding visitor addresses. Ask the server administrator to check IP forwarding.",
    not_applied:"The proxy settings have not taken effect. Ask the server administrator to restart VAULT."
  };
  $("#signinNote").innerHTML=IP_FIX[d.ip_diag]?`<div class="rad-note"><b>Visitor IP addresses unavailable.</b> ${IP_FIX[d.ip_diag]} Existing records will stay unchanged.</div>`:"";
  const total=d.pagination?.total??d.rows.length;
  $("#signinCount").textContent=`${fmtNum(total)} event${total===1?"":"s"}`;
  if(!d.rows.length){$("#signinList").innerHTML='<div class="empty"><b>No matching sign-ins</b>Change the account, result or search.</div>';return}
  const rows=d.rows,bar=serverBar("signins",d.pagination);
  morph($("#signinList"),`<div class="tbl"><table><thead><tr><th>Time</th><th>Account</th><th class="ctr">Result</th><th class="ctr">IP address</th><th>Browser</th></tr></thead><tbody>`+
    rows.map(r=>`<tr data-key="${esc(r.id??[r.ts,r.account,r.result,r.ip].join("|"))}"><td class="when">${fmtWhen(r.ts)}</td><td><strong>${esc(r.account||"-")}</strong></td>
      <td class="ctr"><span class="pill ${r.result==="Signed in"?"UP":(r.result==="Failed"||r.result==="Blocked")?"DOWN":""}">${esc(r.result)}</span>${r.occurrences>1?`<span class="sub">${fmtNum(r.occurrences)} attempts</span>`:""}${r.reason?`<span class="sub">${esc(r.reason)}</span>`:""}</td>
      <td class="m ctr">${esc(r.ip||"-")}</td><td>${esc(r.browser||"-")}</td></tr>`).join("")+`</tbody></table></div>`+bar);
}
$o("#signinRefresh").onclick=loadSignins;
$o("#signinAccount").onchange=$o("#signinResult").onchange=()=>{PAGES.signins=1;loadSignins()};
$o("#signinQ").oninput=()=>{++signinSeq;clearTimeout(signinT);signinT=setTimeout(()=>{PAGES.signins=1;loadSignins()},350)};
$o("#userList").addEventListener("click",e=>{
  const b=e.target.closest("[data-user-history]");if(!b)return;
  $("#signinAccount").value=b.dataset.userHistory;PAGES.signins=1;loadSignins();
  $("#signinPanel").scrollIntoView({behavior:"smooth",block:"start"});
});
const udlg=$("#udlg"),ufrm=$("#ufrm");let uEdit=null;
function openUser(u){
  uEdit=u?u.id:null;ufrm.reset();const f=ufrm.elements;
  $("#uTitle").textContent=u?"Edit user":"Add user";
  f.username.value=u?u.username:"";f.username.readOnly=!!u;
  f.role.value=u?u.role:"viewer";f.active.checked=u?!!u.active:true;
  f.password.required=!u;f.password.type="password";f.password.placeholder=u?"Leave empty to keep the current password":"At least 12 characters";
  udlg.querySelector(".eye").textContent="Show";
  const self=!!u&&(u.id===currentUserId()||u.first);f.role.disabled=self;f.active.disabled=self;   /* you, and the first account, cannot be demoted or disabled */
  udlg.showModal();
}
$o("#addUser").onclick=()=>openUser();
const editUser=id=>openUser(users.find(u=>u.id===id));
const delUser=async id=>{
  const u=users.find(x=>x.id===id);if(!u)return;
  if(await confirmAction({title:"Delete this user?",message:"They will no longer be able to sign in.",detail:u.username,confirm:"Delete user",run:()=>api("/api/users/"+id,{method:"DELETE"})})){toast("The account was removed and can no longer sign in.",{title:"User deleted"});sfx.play("del");loadUsers()}
};
/* Edit / Delete buttons of the users table (inline onclick is blocked by the Content-Security-Policy) */
document.addEventListener("click",e=>{
  const b=e.target.closest("[data-user-edit],[data-user-del]");if(!b)return;
  b.dataset.userEdit!==undefined?editUser(Number(b.dataset.userEdit)):delUser(Number(b.dataset.userDel));
});
ufrm.onsubmit=async e=>{
  e.preventDefault();const f=ufrm.elements;
  const b={username:f.username.value.trim(),role:f.role.value,password:f.password.value,active:f.active.checked};
  try{
    await api(uEdit?"/api/users/"+uEdit:"/api/users",J(uEdit?"PUT":"POST",b));
    sfx.play(uEdit?"ok":"add");udlg.close();toast(uEdit?"The account changes were saved.":(b.active?"The new account can sign in now.":"The new account was created as disabled."),{title:uEdit?"User updated":"User added"});loadUsers();
  }catch(err){formError(ufrm,err)}
};
