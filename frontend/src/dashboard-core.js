import { mountLanguage } from './language.ts';
import { mountTheme, readTheme, applyTheme } from './theme.ts';
import { mountDevices } from './devices.ts';
import { mountPairPanel } from './pairing.ts';
import { FULL_ACCOUNT, FULL_ROOT } from './pairing-contract';
import { mountConnector } from './connector.ts';
const zh={
  "Language": "语言",
  "Sign out": "退出登录",
  "Checking sign-in status…": "正在检查登录状态…",
  "Try again": "重试",
  "Show credential": "显示凭据",
  "Enter your credential": "请输入凭据",
  "Device": "设备",
  "Status": "状态",
  "Client version": "客户端版本",
  "Actions": "操作",
  "Local development preview. Google and email OAuth are not enabled.": "本地开发预览，暂未启用 Google 或邮箱 OAuth。",
  "Local test owner credential": "本地测试凭据",
  "Continue": "继续",
  "The credential remains in this page’s memory and is not saved in the browser.": "凭据仅保留在当前页面内存中，不会保存到浏览器。",
  "Sign in with the verified owner account. This is a local development preview.": "请使用已验证的所有者账号登录。当前为本地开发预览。",
  "Sign in": "登录",
  "Sign in with test identity provider": "使用测试身份提供方登录",
  "Sign in with Google": "使用 Google 账号登录",
  "Your devices": "我的设备",
  "Connect your computers and use them with AI assistants.": "连接电脑，让 AI 助手直接协助你工作。",
  "Refresh": "刷新",
  "Registered devices": "已注册设备",
  "Pair a device": "配对设备",
  "Install the client": "安装客户端",
  "Operating system": "操作系统",
  "v0.2.2 · Run in a Linux terminal as the current OS user.": "v0.2.2 · 在 Linux 终端以当前系统账户运行。",
  "v0.2.2 · Non-elevated x64 PowerShell. Admin-group: sign-in startup; standard local: boot task.": "v0.2.2 · 普通权限的 64 位 PowerShell。管理员组登录后启动；标准本地账号使用开机任务。",
  "Installation command": "安装命令",
  "Copy command": "复制命令",
  "HTTPS runs the installer directly; the package checksum is verified, not the script.": "HTTPS 直接执行安装脚本；校验安装包，不独立校验脚本。",
  "Copy the command from the field": "复制失败，请手动复制命令",
  "Confirm OS account access locally, then select the MCP client. Action approvals stay separate; background startup needs local authorization.": "本机确认系统账号权限，配对时选择 MCP 客户端。操作审批独立；后台运行需本机授权。",
  "Verify the device": "验证设备",
  "Enter the code shown on your device.": "输入设备显示的验证码。",
  "Verification code": "验证码",
  "Enter the verification code.": "请输入验证码。",
  "Use the 12-character code (0–9, A–F).": "请输入 12 位验证码（0–9、A–F）。",
  "Device code": "设备验证码",
  "Verify": "验证",
  "Check this device": "确认此设备",
  "Authorize device": "授权设备",
  "Machine-wide Linux root access": "Linux 整机 root 权限",
  "This device has locally authorized machine-wide root access. Choose which authorized MCP client may use it.": "设备已在本机授权整机 root 权限。请选择可使用该设备的已授权 MCP 客户端。",
  "Current OS account access": "当前操作系统账户访问范围",
  "The device has authorized access within its current operating-system account. Choose which authorized MCP client may use this device.": "设备已在本机确认当前操作系统账户的访问范围。请选择可使用该设备的已授权 MCP 客户端。",
  "Authorized MCP client": "已授权的 MCP 客户端",
  "Connect and authorize an MCP client first, then verify again.": "请先连接并授权 MCP 客户端，再重新验证。",
  "The previously selected client is no longer eligible. Verify again or reconnect that client.": "此前选定的客户端已不再符合授权条件。请重新验证，或重新连接该客户端。",
  "Previously selected client (locked)": "此前选定的客户端（不可更改）",
  "Unnamed client": "未命名客户端",
  "Unverified client name": "客户端名称未经验证",
  "Selected": "已选定",
  "Client identity and callbacks": "客户端身份与回调地址",
  "Client ID": "客户端 ID",
  "Active callbacks": "有效回调地址",
  "Cancel": "取消",
  "Connect an AI assistant": "连接 AI 助手",
  "Use your own Remote MCP endpoint with ChatGPT, Claude or Codex.": "在 ChatGPT、Claude 或 Codex 中添加下方地址。",
  "MCP server URL": "MCP 服务器地址",
  "Copy": "复制",
  "This preview uses a loopback address. Public deployment is not enabled.": "当前预览使用本地回环地址，未启用公网部署。",
  "Help": "帮助",
  "Online": "在线",
  "Offline": "离线",
  "Version not reported": "版本未上报",
  "Device-reported {version} · {channel}": "设备自报 {version} · {channel}",
  "Preview": "预览版",
  "Stable": "稳定版",
  "Pre-release": "预发布版",
  "Preview update available: {version}": "可升级预览版：{version}",
  "Matches published preview": "与当前已发布预览版一致",
  "Newer than the published preview": "高于当前已发布预览版",
  "Stable update available: {version}": "可升级稳定版：{version}",
  "Matches published stable version": "与当前已发布稳定版一致",
  "Newer than the published stable version": "高于当前已发布稳定版",
  "No stable release listed": "暂无已列出的稳定版",
  "Manual upgrade only": "仅支持手动升级",
  "Disconnect": "断开连接",
  "Revoke": "撤销授权",
  "Disconnect device": "断开设备连接",
  "Revoke device access": "撤销设备授权",
  "Stop remote access to {name}?": "确定停止对 {name} 的远程访问？",
  "Revoke access for {name}? A new pairing will be required.": "确定撤销 {name} 的访问权限？此设备需要重新配对。",
  "Device rejected disconnect": "设备拒绝断开连接",
  "Disconnect requested": "已请求断开连接",
  "Device revoked": "已撤销设备授权",
  "{count} device": "{count} 台设备",
  "{count} devices": "{count} 台设备",
  "No devices yet. Pair a device to get started.": "暂无设备，配对一台设备即可开始使用。",
  "Sign-out failed": "退出登录失败",
  "Could not check sign-in status": "无法检查登录状态",
  "Copied": "已复制",
  "Copy the URL from the field": "复制失败，请手动复制地址",
  "Authorized. Waiting for the device to connect.": "设备已授权，正在等待连接。",
  "Sign in first": "请先登录",
  "Unexpected response": "服务器返回了非预期响应",
  "Request failed: {status}": "请求失败（HTTP {status}）",
  "Request failed. Please try again.": "操作失败，请重试。",
  "Sign in with the verified owner account.": "请使用已验证的所有者账号登录。",
};
const installCommands=Object.freeze({linux:"curl -fsSL https://ai-commander.hcsi.cc/install/linux.sh | sh",windows:"irm https://ai-commander.hcsi.cc/install/windows.ps1 | iex"});
const LOCALE_KEY='ai-commander.dashboard.locale';
function initialLocale(){
 try{const saved=localStorage.getItem(LOCALE_KEY);if(saved==='zh-CN'||saved==='en')return saved}catch{}
 return /^zh(?:-|$)/i.test(navigator.language||'')?'zh-CN':'en';
}
let locale=initialLocale(),devices=[],lastMessage=null;
function t(key,values={}){const phrase=locale==='zh-CN'?(zh[key]||key):key;return phrase.replace(/\{(\w+)\}/g,(_,name)=>String(values[name]??''))}
function applyLocale(){
 document.documentElement.lang=locale;
 for(const n of document.querySelectorAll('[data-i18n]'))n.textContent=t(n.dataset.i18n);
 for(const n of document.querySelectorAll('[data-placeholder]'))n.placeholder=t(n.dataset.placeholder);
 for(const n of document.querySelectorAll('[data-aria]'))n.setAttribute('aria-label',t(n.dataset.aria));
 languageControl.setLocale(locale);themeControl.setLocale(locale);pairView.setLocale(locale);connectorView.setLocale(locale);
 if(loggedIn())renderDevices();
 if(lastMessage)$('message').textContent=t(lastMessage.key,lastMessage.values);
}
function setLocale(next){locale=next;try{localStorage.setItem(LOCALE_KEY,next)}catch{}applyLocale()}
class UiError extends Error{constructor(key,values={}){super(key);this.key=key;this.values=values}}
function showError(error){message(error instanceof UiError?error.key:'Request failed. Please try again.',true,error instanceof UiError?error.values:{})}

const $=id=>document.getElementById(id);let owner='',csrf='',mode='loading',noticeTimer=null,refreshTimer=null;
function positionMessage(){
 if(!lastMessage)return;
 const header=document.querySelector('.header');
 if(header)$('message').style.setProperty('--message-top',Math.min(144, Math.max(12,Math.ceil(header.getBoundingClientRect().bottom+8)))+'px');
}
function message(key,error=false,values={}){const n=$('message');lastMessage={key,values};positionMessage();n.textContent=t(key,values);n.classList.toggle('error',error);clearTimeout(noticeTimer);noticeTimer=setTimeout(()=>{n.textContent='';lastMessage=null},3500)}
if(typeof ResizeObserver==='function')new ResizeObserver(positionMessage).observe(document.querySelector('.header'));
window.addEventListener('scroll',positionMessage,{passive:true});
window.addEventListener('resize',positionMessage,{passive:true});
function clearMatchingMessage(key){if(lastMessage?.key===key){clearTimeout(noticeTimer);$('message').textContent='';$('message').classList.remove('error');lastMessage=null}}
function loggedIn(){return mode==='oidc'?Boolean(csrf):mode==='local'&&Boolean(owner)}
async function request(path,method='GET',body,signal){
 if(!loggedIn())throw new UiError('Sign in first');
 const headers=mode==='oidc'?(method==='GET'?{}:{'X-AIC-CSRF':csrf}):{Authorization:`Bearer ${owner}`};
 const opts={method,headers,cache:'no-store',credentials:mode==='oidc'?'same-origin':'omit'};
 if(signal)opts.signal=signal;
 if(body!==undefined){opts.headers['Content-Type']='application/json';opts.body=JSON.stringify(body)}
 const res=await fetch(path,opts);let data;try{data=await res.json()}catch{throw new UiError('Unexpected response')}
 if(!res.ok){if(res.status===401&&mode==='oidc')resetSession();throw new UiError('Request failed: {status}',{status:res.status})}
 return data
}
// Checked against the published GitHub release; updated only after a new
// release is actually published. No external queries or automatic upgrades.
const publishedReleases=Object.freeze({Preview:'v0.1.0-preview.1'});
function parseReleaseTag(raw){
 if(typeof raw!=='string'||raw.length>64)return null;
 const m=/^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/.exec(raw);
 if(!m||m[0]!==raw)return null;
 const pre=m[4]?m[4].split('.'):[];
 if(pre.some(x=>/^0[0-9]+$/.test(x)))return null;
 return {core:m.slice(1,4),pre,channel:pre.length?(pre[0]==='preview'?'Preview':'Pre-release'):'Stable'};
}
function compareNumber(a,b){return a.length!==b.length?(a.length<b.length?-1:1):(a===b?0:a<b?-1:1)}
function compareReleaseTags(a,b){
 for(let i=0;i<3;i++){const d=compareNumber(a.core[i],b.core[i]);if(d)return d}
 if(!a.pre.length||!b.pre.length)return a.pre.length===b.pre.length?0:a.pre.length?-1:1;
 for(let i=0;i<Math.min(a.pre.length,b.pre.length);i++){
  const x=a.pre[i],y=b.pre[i],xn=/^[0-9]+$/.test(x),yn=/^[0-9]+$/.test(y);
  if(x===y)continue;
  if(xn&&yn)return compareNumber(x,y);
  if(xn!==yn)return xn?-1:1;
  return x<y?-1:1;
 }
 return a.pre.length===b.pre.length?0:a.pre.length<b.pre.length?-1:1;
}
Object.assign(globalThis,{parseReleaseTag,compareReleaseTags});
function deviceRelease(d){
 const tag=d.status==='online'?parseReleaseTag(d.release_version):null;
 if(!tag)return {label:t('Version not reported')};
 const info={label:t('Device-reported {version} · {channel}',{version:d.release_version,channel:t(tag.channel)})};
 // Stable releases differ by platform; the device wire reports only a version.
 // Never infer OS from a name, a version, or a browser/device request.
 if(tag.channel==='Stable'){
  return {label:t('{version} · {channel}',{version:d.release_version,channel:t(tag.channel)})};
 }
 // Preview notices remain advisory and compare only that same channel.
 const publishedRelease=publishedReleases[tag.channel];
 const published=parseReleaseTag(publishedRelease);
 if(published?.channel===tag.channel){
  const order=compareReleaseTags(tag,published),preview=tag.channel==='Preview';
  if(order<0){
   info.link=t(preview?'Preview update available: {version}':'Stable update available: {version}',{version:publishedRelease});
   info.href='https://github.com/hctty27/ai-commander/releases/tag/'+publishedRelease;
   info.status=t('Manual upgrade only');
  }else{
   info.status=t(preview?(order===0?'Matches published preview':'Newer than the published preview'):(order===0?'Matches published stable version':'Newer than the published stable version'));
  }
 }
 return info;
}
async function deviceAction(kind,d){
 try{
  if(kind==='disconnect'){
   const result=await request('/device/disconnect','POST',{device_id:d.id});
   if(result.isError)throw new UiError('Device rejected disconnect');
   message('Disconnect requested');await refresh();
  }else if(kind==='revoke'){
   await request('/device/revoke','POST',{device_id:d.id});message('Device revoked');await refresh();
  }
 }catch(e){showError(e)}
}
const deviceView=mountDevices(t,deviceRelease,deviceAction);
function renderDevices(){const d=devices;$('device-count').textContent=t(d.length===1?'{count} device':'{count} devices',{count:d.length});deviceView.update(d,locale)}
async function refresh(signal){if(!loggedIn())return;const d=await request('/devices','GET',undefined,signal);if(!loggedIn())return;devices=d;renderDevices()}
function resetSession(){owner='';csrf='';devices=[];clearInterval(refreshTimer);$('app').hidden=true;$('signin').hidden=false;$('signout').hidden=true;deviceView.update([],locale);pairView.reset();}
async function enterDashboard(signal){await refresh(signal);$('signin').hidden=true;$('app').hidden=false;$('signout').hidden=false;const local=['localhost','127.0.0.1','[::1]'].includes(location.hostname);connectorView.show(location.origin+'/mcp',local);clearInterval(refreshTimer);refreshTimer=setInterval(()=>{if(!document.hidden)refresh().catch(e=>showError(e))},5000)}
function revealCredential(visible){
 $('credential').type=visible?'text':'password';
 $('reveal').setAttribute('aria-pressed',String(visible));
}
$('reveal').onclick=()=>revealCredential($('credential').type==='password');
function credentialError(invalid){
 const field=$('credential'),error=$('credential-error');
 field.setAttribute('aria-invalid',String(invalid));
 if(invalid)field.setAttribute('aria-describedby','credential-error');
 else field.removeAttribute('aria-describedby');
 error.hidden=!invalid;
 if(invalid)message('Enter your credential',true);
 else clearMatchingMessage('Enter your credential');
}
$('credential').oninput=()=>credentialError(false);
$('signin-form').onsubmit=async e=>{
 e.preventDefault();
 if(mode!=='local')return;
 if(!$('credential').value.trim()){credentialError(true);$('credential').focus();return}
 credentialError(false);
 const submit=e.currentTarget.querySelector('[type="submit"]');
 submit.disabled=true;
 owner=$('credential').value;
 $('credential').value='';
 revealCredential(false);
 try{await enterDashboard()}
 catch(err){resetSession();showError(err)}
 finally{submit.disabled=false}
};
$('signout').onclick=async()=>{try{if(mode==='oidc'){const response=await fetch('/signin/logout',{method:'POST',credentials:'same-origin',cache:'no-store',body:new URLSearchParams({csrf,consent_id:''})});if(!response.ok)throw new UiError('Sign-out failed')}resetSession();clearTimeout(noticeTimer);$('message').textContent='';$('message').classList.remove('error');lastMessage=null}catch(e){showError(e)}};
async function initAuth(){
 $('signin').hidden=true;
 $('app').hidden=true;
 $('local-auth').hidden=true;
 $('oidc-auth').hidden=true;
 $('session-loading').hidden=false;
 $('retry').hidden=true;
 const controller=new AbortController();
 const deadline=setTimeout(()=>controller.abort(),12000);
 try{
   const response=await fetch('/admin/session',{cache:'no-store',credentials:'same-origin',signal:controller.signal});
   if(!response.ok)throw new UiError('Could not check sign-in status');
   const session=await response.json();
   mode=session.mode;
   if(mode==='oidc'){
     const notice=$('oidc-auth').querySelector('.notice');
     notice.dataset.i18n=session.mock?'Sign in with the verified owner account. This is a local development preview.':'Sign in with the verified owner account.';
     notice.textContent=t(notice.dataset.i18n);
     const link=$('oidc-link');
     link.classList.toggle('google',!session.mock);
     const label=link.querySelector('span');
     label.dataset.i18n=session.mock?'Sign in with test identity provider':'Sign in with Google';
     label.textContent=t(label.dataset.i18n);
     $('oidc-auth').hidden=false;
     if(session.authenticated){
       if(typeof session.csrf!=='string'||!session.csrf)throw new UiError('Unexpected response');
       csrf=session.csrf;await enterDashboard(controller.signal);
     }else $('signin').hidden=false;
   }else if(mode==='local'){
     $('local-auth').hidden=false;$('signin').hidden=false;
   }else throw new UiError('Unexpected response');
 }catch(e){
   resetSession();
   showError(controller.signal.aborted?new UiError('Could not check sign-in status'):e);
   $('retry').hidden=false;
 }finally{clearTimeout(deadline);$('session-loading').hidden=true}
}
$('retry').onclick=initAuth;
const pairView=mountPairPanel(locale,t,installCommands,
 code=>request('/device/verify','POST',{user_code:code}),
 async (code,selectedClientId,access)=>{const full=access===FULL_ACCOUNT||access===FULL_ROOT;if(full!==Boolean(selectedClientId)||(!full&&access!==undefined))throw new UiError('Unexpected response');const body=full?{user_code:code,selected_client_id:selectedClientId}:{user_code:code};if(access===FULL_ROOT)body.requested_access=FULL_ROOT;const result=await request('/device/approve','POST',body);if(!result||result.approved!==true||result.requested_access!==access)throw new UiError('Unexpected response');message('Authorized. Waiting for the device to connect.');await refresh()},
 async command=>{try{await navigator.clipboard.writeText(command);clearMatchingMessage('Copy the command from the field');return true}catch{message('Copy the command from the field',true);return false}},
 showError,
 key=>{if(key)message(key,true);else {clearMatchingMessage('Enter the verification code.');clearMatchingMessage('Use the 12-character code (0–9, A–F).')}});
const connectorView=mountConnector(locale,t,async endpoint=>{try{await navigator.clipboard.writeText(endpoint);clearMatchingMessage('Copy the URL from the field');return true}catch{message('Copy the URL from the field',true);return false}});
const initialTheme=readTheme();
applyTheme(initialTheme,false);
const themeControl=mountTheme(locale,initialTheme,(value)=>{applyTheme(value,true);themeControl.setMode(value)});
const languageControl=mountLanguage(locale,setLocale);applyLocale();initAuth();
$('reload').onclick=async()=>{
 const button=$('reload');
 if(button.disabled)return;
 button.disabled=true;
 button.setAttribute('aria-busy','true');
 try{await refresh()}
 catch(e){showError(e)}
 finally{button.disabled=false;button.setAttribute('aria-busy','false')}
};
