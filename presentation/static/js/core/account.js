/* VAULT - core/account.js
   The signed-in account, on every page: who you are (ME), sign out, change your own password,
   and the Show / Hide button of every password field.
   The role is rendered by the server as a class on <body> (r-admin / r-operator / r-viewer); CSS hides
   buttons the role may not use (.adm = administrator only, .op = operator and administrator). */

let ME={};
const ROLE_LABEL={admin:"Administrator",operator:"Operator",viewer:"Viewer"};
async function loadMe(){
  ME=await api("/api/me");
  document.body.classList.remove("r-admin","r-operator","r-viewer");document.body.classList.add("r-"+ME.role);
  $("#meName").textContent=ME.username;$("#meAv").textContent=(ME.username||"?")[0].toUpperCase();$("#meRole").textContent=ROLE_LABEL[ME.role];
  $("#userMenu summary").setAttribute("aria-label",`${$("#meAv").textContent} ${ME.username} ${$("#meRole").textContent} Account menu`);
}
$("#outBtn").onclick=async()=>{
  try{const r=await fetch("/logout",{method:"POST",headers:headers(false)});if(!r.ok)throw new Error()}catch(e){toast("Your session could not be closed. Check the connection and try again.",{type:"error",title:"Sign out failed"});return}
  try{sessionStorage.removeItem("devListCache");localStorage.removeItem("devListCache")}catch(e){}
  location.href="/login?reason=signed-out";
};
document.addEventListener("click",e=>{
  if(!e.target.classList.contains("eye"))return;
  const i=e.target.previousElementSibling,hide=i.type==="password",what=i.name==="newpw"?"new password":"password";
  i.type=hide?"text":"password";e.target.textContent=hide?"Hide":"Show";
  e.target.setAttribute("aria-pressed",String(hide));
  e.target.setAttribute("aria-label",(hide?"Hide ":"Show ")+what);
});

const mdlg=$("#mdlg"),mfrm=$("#mfrm");
$("#pwBtn").onclick=()=>{mfrm.reset();mfrm.elements.newpw.type="password";const eye=mdlg.querySelector(".eye");eye.textContent="Show";eye.setAttribute("aria-pressed","false");eye.setAttribute("aria-label","Show new password");mdlg.showModal()};
mfrm.onsubmit=async e=>{
  e.preventDefault();const f=mfrm.elements;
  if(f.newpw.value!==f.confirm.value){setFieldError(f.confirm,"The confirmation does not match the new password. Type the same password in both fields.");return f.confirm.focus()}
  try{await api("/api/me/password",J("POST",{current:f.current.value,new:f.newpw.value}));sfx.play("ok");mdlg.close();toast("Use the new password the next time you sign in.",{title:"Password changed"})}
  catch(err){formError(mfrm,err,{new:"newpw"})}
};
