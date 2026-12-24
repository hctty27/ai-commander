'use strict';
const $=id=>document.getElementById(id);let owner='',csrf='',mode='loading',verified=null,noticeTimer=null,refreshTimer=null;
const el=(tag,text,klass)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=text;if(klass)n.className=klass;return n};
function message(text,error=false){const n=$('message');n.textContent=text;n.classList.toggle('error',error);clearTimeout(noticeTimer);noticeTimer=setTimeout(()=>{n.textContent=''},3500)}
function loggedIn(){return mode==='oidc'?Boolean(csrf):mode==='local'&&Boolean(owner)}
async function request(path,method='GET',body){
 if(!loggedIn())throw Error('Sign in first');
 const headers=mode==='oidc'?(method==='GET'?{}:{'X-AIC-CSRF':csrf}):{Authorization:`Bearer ${owner}`};
 const opts={method,headers,cache:'no-store',credentials:mode==='oidc'?'same-origin':'omit'};
 if(body!==undefined){opts.headers['Content-Type']='application/json';opts.body=JSON.stringify(body)}
 const res=await fetch(path,opts);let data;try{data=await res.json()}catch{throw Error('Unexpected response')}
 if(!res.ok){if(res.status===401&&mode==='oidc')resetSession();throw Error(data.error||`Request failed: ${res.status}`)}
 return data
}
function button(label,klass,action){let b=el('button',label,klass);b.onclick=async()=>{b.disabled=true;try{await action()}catch(e){message(e.message,true)}finally{b.disabled=false}};return b}
function rowDevice(d){const row=el('div',undefined,'row'),info=el('div',undefined,'row-info');info.append(el('div',d.device_name,'row-name'),el('div',d.id,'row-id'));const badge=el('span',d.status==='online'?'Online':'Offline',`badge ${d.status==='online'?'online':''}`);const actions=el('div',undefined,'inline');if(d.status==='online'){actions.append(button('Disconnect','ghost',async()=>{if(!confirm(`Stop remote access to ${d.device_name}?`))return;const result=await request('/device/disconnect','POST',{device_id:d.id});if(result.isError)throw Error('Device rejected disconnect');message('Disconnect requested');await refresh()}))}actions.append(button('Revoke','danger',async()=>{if(!confirm(`Revoke access for ${d.device_name}? A new pairing will be required.`))return;await request('/device/revoke','POST',{device_id:d.id});message('Device revoked');await refresh()}));row.append(info,badge,actions);return row}
function rowReview(r){const div=el('div',undefined,'review');div.append(el('strong',r.summary),el('p',`${r.tool_name} · ${r.device_name} · ${r.device_id}`),el('pre',JSON.stringify(r.arguments,null,2)));const actions=el('div',undefined,'inline');actions.append(button('Run once','primary',async()=>{const res=await request('/review/decision','POST',{review_id:r.review_id,run:true});message(res.isError?'Device rejected the request':'Review accepted',Boolean(res.isError));await refresh()}),button('Cancel','ghost',async()=>{await request('/review/decision','POST',{review_id:r.review_id,run:false});message('Review cancelled');await refresh()}));div.append(actions);return div}
async function refresh(){if(!loggedIn())return;const [d,r]=await Promise.all([request('/devices'),request('/review/pending')]);$('device-count').textContent=`${d.length} device${d.length===1?'':'s'}`;$('device-rows').replaceChildren(...(d.length?d.map(rowDevice):[el('p','No devices yet. Pair a device to get started.','subtle')]));$('review-rows').replaceChildren(...(r.length?r.map(rowReview):[el('p','No pending reviews.','subtle')]))}
function resetSession(){owner='';csrf='';verified=null;clearInterval(refreshTimer);$('app').hidden=true;$('signin').hidden=false;$('signout').hidden=true;$('device-rows').replaceChildren();$('review-rows').replaceChildren();$('pair-confirm').hidden=true;$('pair-code').value='';}
async function enterDashboard(){await refresh();$('signin').hidden=true;$('app').hidden=false;$('signout').hidden=false;$('endpoint').value=location.origin+'/mcp';clearInterval(refreshTimer);refreshTimer=setInterval(()=>{if(!document.hidden)refresh().catch(e=>message(e.message,true))},5000)}
$('signin-form').onsubmit=async e=>{e.preventDefault();if(mode!=='local')return;owner=$('credential').value;$('credential').value='';try{await enterDashboard()}catch(err){resetSession();message(err.message,true)}};
$('signout').onclick=async()=>{try{if(mode==='oidc'){const response=await fetch('/signin/logout',{method:'POST',credentials:'same-origin',cache:'no-store',body:new URLSearchParams({csrf,consent_id:''})});if(!response.ok)throw Error('Sign-out failed')}resetSession();message('Signed out')}catch(e){message(e.message,true)}};
async function initAuth(){
 try{
    const response=await fetch('/admin/session',{cache:'no-store',credentials:'same-origin'});if(!response.ok)throw Error('Could not check sign-in status');
    const session=await response.json();mode=session.mode;
    $('local-auth').hidden=mode!=='local';$('oidc-auth').hidden=mode!=='oidc';
    if(mode==='oidc'){$('oidc-link').textContent=session.mock?'Sign in with test identity provider':'Sign in with Google';if(session.authenticated){csrf=session.csrf;await enterDashboard()}}
 }catch(e){resetSession();message(e.message,true)}
}
initAuth();
$('reload').onclick=()=>refresh().catch(e=>message(e.message,true));$('copy-endpoint').onclick=()=>navigator.clipboard.writeText($('endpoint').value).then(()=>message('Copied'),()=>message('Copy the URL from the field',true));
$('pair-form').onsubmit=async e=>{e.preventDefault();try{const code=$('pair-code').value.trim().toUpperCase();verified=await request('/device/verify','POST',{user_code:code});$('pair-name').textContent=`${verified.device_name} · ${verified.user_code}`;$('pair-confirm').hidden=false}catch(err){verified=null;$('pair-confirm').hidden=true;message(err.message,true)}};
$('pair-cancel').onclick=()=>{verified=null;$('pair-confirm').hidden=true};$('pair-approve').onclick=async()=>{if(!verified)return;const code=verified.user_code;verified=null;$('pair-confirm').hidden=true;try{await request('/device/approve','POST',{user_code:code});$('pair-code').value='';message('Authorized. Waiting for the device to connect.');await refresh()}catch(e){message(e.message,true)}};
