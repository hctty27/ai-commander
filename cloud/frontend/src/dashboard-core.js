import { mountLanguage } from './language.ts';
import { mountTheme, readTheme, applyTheme } from './theme.ts';
import { mountDevices } from './devices.ts';
import { mountPairPanel } from './pairing.ts';
import { FULL_ACCOUNT, FULL_ROOT } from './pairing-contract';
import { mountConnector } from './connector.ts';
import { mountAccountViews } from './account-view';
import { mountAuthorizedClients } from './authorized-clients';
import { readAuthorizedClients } from './authorized-clients-contract';
import { emailAuthText } from './email-auth-copy';
import { captureAccountFlow, readAccountCapabilities, submitAccount, linkGoogle } from './account-http';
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
  "Authorized clients": "已授权客户端",
  "Authorized": "已授权",
  "Client details": "客户端详情",
  "Latest expiry: {time}": "最晚到期：{time}",
  "Client details for {name}": "{name} 的客户端详情",
  "Device details for {name}": "{name} 的设备详情",
  "Expires {time}": "到期时间：{time}",
  "{days} days remaining": "剩余 {days} 天",
  "Authorization expiry unknown": "授权期限未知",
  "Extend authorization": "延长授权",
  "Keep the same authorization for {name}. Maximum validity is 90 days from today.": "继续为 {name} 保留原授权，有效期最长为从今天起 90 天。",
  "Extend by": "延长时间",
  "{days} days": "{days} 天",
  "New expiration: {time}": "新的到期时间：{time}",
  "Authorization changed. Refresh and try again.": "授权状态已变更，请刷新后重试。",
  "Authorization extended": "已延长授权",
  "OS not reported": "系统未上报",
  "Device details": "设备详情",
  "Last connection event: {time}": "最后连接记录：{time}",
  "Last connection event unknown": "连接记录未知",
  "Use ai-commander update once to {version}": "请执行 ai-commander update 更新至 {version}",
  "Authorized at {time}": "授权时间：{time}",
  "Loading authorized clients…": "正在加载已授权客户端…",
  "Could not load authorized clients": "无法加载已授权客户端",
  "No authorized clients yet.": "暂无已授权客户端。",
  "Revoke client authorization": "撤销客户端授权",
  "Revoke {name} for this account? The client must be authorized again. Devices remain paired.": "确定撤销 {name} 对当前账户的授权？该客户端需要重新授权，设备配对保留。",
  "Client authorization revoked": "已撤销客户端授权",
  "Pair a device": "配对设备",
  "Install the client": "安装客户端",
  "Operating system": "操作系统",
  "Installation command": "安装命令",
  "Copy command": "复制命令",
  "Copy the command from the field": "复制失败，请手动复制命令",
  "Verify the device": "验证设备",
  "Please wait…": "请稍候…",
  "Enter the code shown on your device.": "输入设备显示的验证码。",
  "Verification code": "验证码",
  "Enter the verification code.": "请输入验证码。",
  "Use the 12-character code (0–9, A–F).": "请输入 12 位验证码（0–9、A–F）。",
  "Device code": "设备验证码",
  "Verify": "验证",
  "Check this device": "确认此设备",
  "Authorize device": "授权设备",
  "Machine-wide Linux root access": "Linux 整机 root 权限",
  "This device has locally authorized machine-wide root access. Authorized MCP clients on your account may use it.": "设备已在本机授权整机 root 权限。你账号下已授权的 MCP 客户端均可使用该设备。",
  "Current OS account access": "当前操作系统账户访问范围",
  "The device has authorized access within its current operating-system account. Authorized MCP clients on your account may use this device.": "设备已在本机确认当前操作系统账户的访问范围。你账号下已授权的 MCP 客户端均可使用该设备。",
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
  "Use the tray to update once to {version}": "请先从托盘更新至 {version}",
  "Update to {version}": "更新至 {version}",
  "Update device": "更新设备",
  "Update": "更新",
  "Update {name} to {version}? Remote access will pause while the device restarts.": "将 {name} 更新至 {version}？设备端程序重启时，远程连接会短暂中断。",
  "Update requested. Check the version after reconnection.": "已请求更新，设备重新连接后请核对版本。",
  "Update unavailable. Refresh the device list.": "更新已不可用，请刷新设备列表。",
  "Update status unknown. Check the device before retrying.": "更新结果未确认，请先核对设备状态。",
  "Rename device": "重命名设备",
  "Rename {name}": "重命名 {name}",
  "Device name": "设备名称",
  "Original name: {name}": "原始名称：{name}",
  "Only the display name changes. The original device name and permissions stay the same.": "仅修改显示名称，不改变设备原始名称和权限。",
  "Restore original name": "恢复原始名称",
  "Use at most 64 characters.": "名称最多 64 个字符。",
  "Device name updated": "设备名称已更新",
  "This name is already used by another device": "此名称已被其他设备使用",
  "Invalid device name": "设备名称无效",
  "Save": "保存",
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
const configuredOrigin=document.documentElement.dataset.releaseOrigin;
const releaseOrigin=typeof configuredOrigin==='string' && /^https:\/\/[a-z0-9.-]+(?::[1-9][0-9]{0,4})?$/.test(configuredOrigin)?configuredOrigin:'https://ai-commander.hcsi.cc';
const configuredRepository=document.documentElement.dataset.releaseRepository;
const releaseRepository=typeof configuredRepository==='string' && /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(configuredRepository)?configuredRepository:'hctty27/ai-commander';
const helpLink=document.getElementById('project-help');
if(helpLink)helpLink.href='https://github.com/'+releaseRepository+'/blob/main/docs/help/pair-device.md';
// Official defaults remain exact for existing installers and local previews.
const installCommands=Object.freeze({linux:"curl -fsSL https://ai-commander.hcsi.cc/install/linux.sh | sh",windows:"irm https://ai-commander.hcsi.cc/install/windows.ps1 | iex"});
const configuredInstallCommands=releaseOrigin==='https://ai-commander.hcsi.cc'?installCommands:Object.freeze({linux:"curl -fsSL "+releaseOrigin+"/install/linux.sh | sh",windows:"irm "+releaseOrigin+"/install/windows.ps1 | iex"});
const LOCALE_KEY='ai-commander.dashboard.locale';
function initialLocale(){
 try{const saved=localStorage.getItem(LOCALE_KEY);if(saved==='zh-CN'||saved==='en')return saved}catch{}
 const regional=document.documentElement.dataset.regionalLanguage;
 if(regional==='zh-CN'||regional==='en')return regional;
 const preferred=Array.from(navigator.languages||[]).find(value=>typeof value==='string'&&value.trim())||navigator.language||'';
 return /^zh(?:-|$)/i.test(preferred)?'zh-CN':'en';
}
let locale=initialLocale(),devices=[],lastMessage=null;
function t(key,values={}){const phrase=locale==='zh-CN'?(zh[key]||emailAuthText(locale,key)):key;return phrase.replace(/\{(\w+)\}/g,(_,name)=>String(values[name]??''))}
function applyLocale(){
 document.documentElement.lang=locale;
 for(const n of document.querySelectorAll('[data-i18n]'))n.textContent=t(n.dataset.i18n);
 for(const n of document.querySelectorAll('[data-placeholder]'))n.placeholder=t(n.dataset.placeholder);
 for(const n of document.querySelectorAll('[data-aria]'))n.setAttribute('aria-label',t(n.dataset.aria));
 languageControl.setLocale(locale);themeControl.setLocale(locale);pairView.setLocale(locale);connectorView.setLocale(locale);accountViews.setLocale(locale);authorizedClientView.setLocale(locale);
 if(loggedIn())renderDevices();
 if(lastMessage)$('message').textContent=t(lastMessage.key,lastMessage.values);
}
function setLocale(next){locale=next;try{localStorage.setItem(LOCALE_KEY,next)}catch{}applyLocale()}
class UiError extends Error{constructor(key,values={}){super(key);this.key=key;this.values=values}}
class StaleSession extends Error{}
function showError(error){if(error instanceof StaleSession)return;message(error instanceof UiError?error.key:'Request failed. Please try again.',true,error instanceof UiError?error.values:{})}

const $=id=>document.getElementById(id);let owner='',csrf='',mode='loading',noticeTimer=null,refreshTimer=null;
let sessionEpoch=0, sessionController=new AbortController(),authInitController=null,signoutPending=false;
let accountCapabilities={enabled:false,registration:false,identity:null,authorizedClients:false};
let authorizedClientRows=[],authorizedClientRevision=0;
const accountFlow=captureAccountFlow(new URL(location.href),path=>history.replaceState(null,'',path));
function ensureSession(epoch){if(epoch!==sessionEpoch)throw new StaleSession()}
function combineSignal(outer){
 const scoped=sessionController.signal;
 if(!outer)return {signal:scoped,cleanup:()=>{}};
 const controller=new AbortController();const abort=()=>controller.abort();
 if(scoped.aborted||outer.aborted)abort();else{scoped.addEventListener('abort',abort,{once:true});outer.addEventListener('abort',abort,{once:true})}
 return {signal:controller.signal,cleanup:()=>{scoped.removeEventListener('abort',abort);outer.removeEventListener('abort',abort)}};
}
function clearMessage(){clearTimeout(noticeTimer);$('message').textContent='';$('message').classList.remove('error');lastMessage=null}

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
async function request(path,method='GET',body,signal,epoch=sessionEpoch){
 ensureSession(epoch);
 if(!loggedIn())throw new UiError('Sign in first');
 const headers=mode==='oidc'?(method==='GET'?{}:{'X-AIC-CSRF':csrf}):{Authorization:`Bearer ${owner}`};
 const linked=combineSignal(signal);
 const opts={method,headers,cache:'no-store',credentials:mode==='oidc'?'same-origin':'omit',signal:linked.signal};
 if(body!==undefined){opts.headers['Content-Type']='application/json';opts.body=JSON.stringify(body)}
 let res,data;
 try{
   res=await fetch(path,opts);ensureSession(epoch);
   try{data=await res.json()}catch{ensureSession(epoch);throw new UiError('Unexpected response')}
   ensureSession(epoch);
 }catch(error){ensureSession(epoch);throw error}finally{linked.cleanup()}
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
  const stable={label:t('{version} · {channel}',{version:d.release_version,channel:t(tag.channel)})};
  const manual=parseReleaseTag(d.manual_update_version);
  if((d.platform==='windows'||d.platform==='linux')&&!d.update&&manual?.channel==='Stable'&&compareReleaseTags(tag,manual)<0){
   stable.status=t(d.platform==='windows'?'Use the tray to update once to {version}':'Use ai-commander update once to {version}',{version:d.manual_update_version});
  }
  return stable;
 }
 // Preview notices remain advisory and compare only that same channel.
 const publishedRelease=publishedReleases[tag.channel];
 const published=parseReleaseTag(publishedRelease);
 if(published?.channel===tag.channel){
  const order=compareReleaseTags(tag,published),preview=tag.channel==='Preview';
  if(order<0){
   info.link=t(preview?'Preview update available: {version}':'Stable update available: {version}',{version:publishedRelease});
   info.href='https://github.com/'+releaseRepository+'/releases/tag/'+publishedRelease;
   info.status=t('Manual upgrade only');
  }else{
   info.status=t(preview?(order===0?'Matches published preview':'Newer than the published preview'):(order===0?'Matches published stable version':'Newer than the published stable version'));
  }
 }
 return info;
}
async function deviceAction(kind,d){
 const epoch=sessionEpoch;
 try{
  if(kind==='update'){
   if(!d.update || !devices.some(row=>row.id===d.id&&row.status==='online'&&row.update?.id===d.update.id)){
    throw new UiError('Update unavailable. Refresh the device list.');
   }
   try{
    const result=await request('/device/update','POST',{device_id:d.id,offer_id:d.update.id},undefined,epoch);
    if(result?.status!=='requested'||result.version!==d.update.version)throw new UiError('Unexpected response');
    message('Update requested. Check the version after reconnection.');
   }catch(error){
    ensureSession(epoch);
    message(error instanceof UiError && [404,409].includes(error.values?.status)?
     'Update unavailable. Refresh the device list.':'Update status unknown. Check the device before retrying.',true);
   }
   await refresh(undefined,epoch);
  }else if(kind==='disconnect'){
   const result=await request('/device/disconnect','POST',{device_id:d.id},undefined,epoch);
   if(result.isError)throw new UiError('Device rejected disconnect');
   message('Disconnect requested');await refresh(undefined,epoch);
  }else if(kind==='revoke'){
   await request('/device/revoke','POST',{device_id:d.id},undefined,epoch);message('Device revoked');await refresh(undefined,epoch);
  }
 }catch(e){showError(e)}
}
async function renameDevice(device,alias){
 const epoch=sessionEpoch;
 try {
  const result=await request('/device/rename','POST',{device_id:device.id,alias},undefined,epoch);
  if(result?.renamed!==true||result.device_id!==device.id)throw new UiError('Unexpected response');
  await refresh(undefined,epoch);
  message('Device name updated');
  return null;
 } catch(error) {
  if(error instanceof UiError && error.values?.status===409)return 'This name is already used by another device';
  if(error instanceof UiError && error.values?.status===400)return 'Invalid device name';
  if(error instanceof StaleSession)return 'Sign in first';
  return 'Request failed. Please try again.';
 }
}
const deviceView=mountDevices(t,deviceRelease,deviceAction,renameDevice);
function renderDevices(){const d=devices;$('device-count').textContent=t(d.length===1?'{count} device':'{count} devices',{count:d.length});deviceView.update(d,locale)}
async function refresh(signal,epoch=sessionEpoch){ensureSession(epoch);if(!loggedIn())return;const d=await request('/devices','GET',undefined,signal,epoch);ensureSession(epoch);if(!loggedIn())return;devices=d;renderDevices()}
async function refreshAuthorizedClients(epoch=sessionEpoch){
 ensureSession(epoch);
 if(!loggedIn()||!accountCapabilities.authorizedClients)return;
 const revision=++authorizedClientRevision,controller=new AbortController(),deadline=setTimeout(()=>controller.abort(),12000);
 authorizedClientView.update(authorizedClientRows,'loading',epoch);
 try{
   const result=readAuthorizedClients(await request('/account/clients','GET',undefined,controller.signal,epoch));
   ensureSession(epoch);
   if(revision!==authorizedClientRevision)return;
   authorizedClientRows=result;authorizedClientView.update(result,'ready',epoch);
 }catch(e){
   if(epoch!==sessionEpoch||revision!==authorizedClientRevision)return;
   authorizedClientRows=[];authorizedClientView.update([],'error',epoch);
 }finally{clearTimeout(deadline)}
}
async function revokeAuthorizedClient(client){
 const epoch=sessionEpoch;
 if(!loggedIn()||!accountCapabilities.authorizedClients||!authorizedClientRows.some(row=>row.client_id===client.client_id))return;
 const controller=new AbortController(),deadline=setTimeout(()=>controller.abort(),15000);
 try{
   const result=await request('/account/clients/revoke','POST',{client_id:client.client_id},controller.signal,epoch);
   ensureSession(epoch);
   if(!result||result.revoked!==true)throw new UiError('Unexpected response');
   authorizedClientRows=authorizedClientRows.filter(row=>row.client_id!==client.client_id);
   ++authorizedClientRevision;
   authorizedClientView.update(authorizedClientRows,'ready',epoch);
   message('Client authorization revoked');
 }catch(e){if(epoch===sessionEpoch)showError(e)}
 finally{clearTimeout(deadline)}
 if(epoch===sessionEpoch)await refreshAuthorizedClients(epoch);
}
async function extendAuthorizedClient(client,family,days){
 const epoch=sessionEpoch;
 if(!loggedIn()||!accountCapabilities.authorizedClients||!authorizedClientRows.some(row=>row.client_id===client.client_id&&row.grant_families.some(g=>g.id===family.id&&g.expires_at===family.expires_at)))return false;
 const controller=new AbortController(),deadline=setTimeout(()=>controller.abort(),15000);
 try{
   const result=await request('/account/clients/extend','POST',{client_id:client.client_id,family_id:family.id,expected_expires_at:family.expires_at,days},controller.signal,epoch);
   ensureSession(epoch);
   if(!Number.isSafeInteger(result?.expires_at)||result.expires_at<=family.expires_at)throw new UiError('Unexpected response');
   message('Authorization extended');return true;
 }catch(e){if(epoch===sessionEpoch)showError(e);return false}
 finally{clearTimeout(deadline);if(epoch===sessionEpoch)await refreshAuthorizedClients(epoch)}
}
function invalidateSession(){
 sessionController.abort();sessionController=new AbortController();sessionEpoch++;
 owner='';csrf='';devices=[];accountCapabilities.identity=null;accountCapabilities.authorizedClients=false;clearInterval(refreshTimer);clearMessage();
 authorizedClientRows=[];++authorizedClientRevision;$('authorized-clients').hidden=true;authorizedClientView.update([],'loading',sessionEpoch);
 signoutPending=false;$('signout').disabled=false;
 $('app').hidden=true;$('signout').hidden=true;$('account-root').hidden=true;
 accountViews.setIdentity(null);deviceView.update([],locale);pairView.setLocalizedInstallers(false);pairView.reset();
 $('reload').disabled=false;$('reload').setAttribute('aria-busy','false');
}
function syncSignIn(view=accountFlow.entry){
 const enabled=mode==='oidc'&&accountCapabilities.enabled;
 $('email-auth-root').hidden=!enabled;
 $('signin-title').hidden=enabled;$('signin-lead').hidden=enabled;
 $('local-auth').hidden=mode!=='local';
 $('oidc-auth').hidden=mode!=='oidc'||(enabled&&view!=='login');
 $('auth-divider').hidden=!(enabled&&view==='login');
 $('oidc-auth').querySelector('.notice').hidden=enabled;
 accountViews.show(enabled,accountCapabilities.registration,accountFlow.entry);
}
function resetSession(){invalidateSession();syncSignIn();$('signin').hidden=false}
async function enterDashboard(signal,epoch=sessionEpoch){
 await refresh(signal,epoch);ensureSession(epoch);
 $('signin').hidden=true;$('app').hidden=false;$('signout').hidden=false;
 const identity=accountCapabilities.identity;
 accountViews.setIdentity(identity);$('account-root').hidden=!identity;
 $('authorized-clients').hidden=!accountCapabilities.authorizedClients;
 if(accountCapabilities.authorizedClients)void refreshAuthorizedClients(epoch);
 const local=['localhost','127.0.0.1','[::1]'].includes(location.hostname);connectorView.show(location.origin+'/mcp',local);
 clearInterval(refreshTimer);refreshTimer=setInterval(()=>{if(!document.hidden)refresh(undefined,epoch).catch(e=>showError(e))},5000)
}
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
 const epoch=sessionEpoch;
 try{await enterDashboard(undefined,epoch)}
 catch(err){if(epoch===sessionEpoch){resetSession();showError(err)}}
 finally{submit.disabled=false}
};
$('signout').onclick=async()=>{
 if(signoutPending||!loggedIn())return;
 const epoch=sessionEpoch;signoutPending=true;$('signout').disabled=true;
 try{
   if(mode==='oidc'){
     const response=await fetch('/signin/logout',{method:'POST',credentials:'same-origin',cache:'no-store',signal:sessionController.signal,body:new URLSearchParams({csrf,consent_id:''})});
     ensureSession(epoch);
     if(!response.ok)throw new UiError('Sign-out failed')
   }
   ensureSession(epoch);resetSession()
 }catch(e){if(epoch===sessionEpoch)showError(e)}
 finally{if(epoch===sessionEpoch){signoutPending=false;$('signout').disabled=false}}
};
async function initAuth(){
 authInitController?.abort();
 invalidateSession();
 const epoch=sessionEpoch,controller=new AbortController();
 authInitController=controller;
 accountCapabilities={enabled:false,registration:false,identity:null,authorizedClients:false};
 mode='loading';
 $('signin').hidden=true;
 $('app').hidden=true;
 $('local-auth').hidden=true;
 $('oidc-auth').hidden=true;
 $('email-auth-root').hidden=true;
 $('auth-divider').hidden=true;
 accountViews.show(false,false,'login');
 $('session-loading').hidden=false;
 $('retry').hidden=true;
 const deadline=setTimeout(()=>controller.abort(),12000);
 try{
   const response=await fetch('/admin/session',{cache:'no-store',credentials:'same-origin',signal:controller.signal});
   ensureSession(epoch);
   if(!response.ok)throw new UiError('Could not check sign-in status');
   const session=await response.json();ensureSession(epoch);
   mode=session.mode;
   if(mode==='oidc'){
     if(typeof session.authenticated!=='boolean')throw new UiError('Unexpected response');
     accountCapabilities=readAccountCapabilities(session);
     pairView.setLocalizedInstallers(session.authenticated===true&&session.localized_installers===true);
     const notice=$('oidc-auth').querySelector('.notice');
     notice.dataset.i18n=session.mock?'Sign in with the verified owner account. This is a local development preview.':'Sign in with the verified owner account.';
     notice.textContent=t(notice.dataset.i18n);
     const link=$('oidc-link');
     link.classList.toggle('google',!session.mock);
     const label=link.querySelector('span');
     label.dataset.i18n=session.mock?'Sign in with test identity provider':'Sign in with Google';
     label.textContent=t(label.dataset.i18n);
     link.href=accountCapabilities.enabled&&accountFlow.consent?'/signin/start?consent_id='+encodeURIComponent(accountFlow.consent):'/signin/dashboard';
     if(accountCapabilities.enabled&&accountFlow.fromLink){
       // Token forms take precedence over any unrelated active browser account.
       // Never fetch or render devices until the user returns to a session view.
       syncSignIn();$('signin').hidden=false;
     }else if(session.authenticated){
       if(typeof session.csrf!=='string'||!session.csrf)throw new UiError('Unexpected response');
       csrf=session.csrf;
       if(accountCapabilities.enabled&&accountFlow.consent){
         // The server resumes consent; this never approves or redirects to a client.
         location.assign('/authorize/resume?consent_id='+encodeURIComponent(accountFlow.consent));
         return
       }
       await enterDashboard(controller.signal,epoch);
     }else {syncSignIn();$('signin').hidden=false}
   }else if(mode==='local'){
     syncSignIn();$('signin').hidden=false;
   }else throw new UiError('Unexpected response');
 }catch(e){
   if(epoch===sessionEpoch){resetSession();showError(controller.signal.aborted?new UiError('Could not check sign-in status'):e);$('retry').hidden=false}
 }finally{
   clearTimeout(deadline);
   if(authInitController===controller){authInitController=null;$('session-loading').hidden=true}
 }
}
async function emailSubmit(action){
 const epoch=sessionEpoch;
 if(mode!=='oidc'||!accountCapabilities.enabled)return {result:'error',reason:'unavailable'};
 if(action.kind==='login'&&loggedIn())return {result:'error',reason:'account_switch_required'};
 const controller=new AbortController(),linked=combineSignal(controller.signal),deadline=setTimeout(()=>controller.abort(),15000);
 try{
   const result=await submitAccount(action,accountFlow,accountCapabilities.registration,linked.signal);
   ensureSession(epoch);
   return result
 }catch(e){ensureSession(epoch);return {result:'error',reason:'unavailable'}}
 finally{clearTimeout(deadline);linked.cleanup()}
}
async function googleLink(email,password){
 const epoch=sessionEpoch;
 if(mode!=='oidc'||!loggedIn()||accountCapabilities.identity?.provider!=='email'||accountCapabilities.identity?.googleLink!=='available')return 'unavailable';
 const controller=new AbortController(),linked=combineSignal(controller.signal),deadline=setTimeout(()=>controller.abort(),15000);
 try{
   const result=await linkGoogle(email,password,csrf,linked.signal);
   ensureSession(epoch);
   if(result.result==='redirecting')location.assign(result.url.href);
   return result.result
 }catch(e){ensureSession(epoch);return 'unavailable'}
 finally{clearTimeout(deadline);linked.cleanup()}
}
function emailViewChanged(view){
 if(!accountCapabilities.enabled||mode!=='oidc')return;
 $('oidc-auth').hidden=view!=='login';$('auth-divider').hidden=view!=='login';
 if(accountFlow.fromLink&&view!=='verify'&&view!=='reset')accountFlow.token=null;
 if(accountFlow.fromLink&&view==='login'){
   accountFlow.fromLink=false;accountFlow.entry='login';
   history.replaceState(null,'','/');
   void initAuth();
 }
}
$('retry').onclick=initAuth;
const pairView=mountPairPanel(locale,t,configuredInstallCommands,
 code=>request('/device/verify','POST',{user_code:code}),
 async (code,access)=>{const epoch=sessionEpoch;const full=access===FULL_ACCOUNT||access===FULL_ROOT;if(!full&&access!==undefined)throw new UiError('Unexpected response');const body={user_code:code};if(access===FULL_ROOT)body.requested_access=FULL_ROOT;const result=await request('/device/approve','POST',body,undefined,epoch);if(!result||result.approved!==true||result.requested_access!==access)throw new UiError('Unexpected response');message('Authorized. Waiting for the device to connect.');try{await refresh(undefined,epoch)}catch(e){if(epoch===sessionEpoch)showError(e)}},
 async command=>{try{await navigator.clipboard.writeText(command);clearMatchingMessage('Copy the command from the field');return true}catch{message('Copy the command from the field',true);return false}},
 error=>error instanceof StaleSession?'':t(error instanceof UiError?error.key:'Request failed. Please try again.',error instanceof UiError?error.values:{}),
 ()=>{});
const connectorView=mountConnector(locale,t,async endpoint=>{try{await navigator.clipboard.writeText(endpoint);clearMatchingMessage('Copy the URL from the field');return true}catch{message('Copy the URL from the field',true);return false}});
const authorizedClientView=mountAuthorizedClients(locale,t,()=>void refreshAuthorizedClients().catch(e=>showError(e)),revokeAuthorizedClient,extendAuthorizedClient);
const accountViews=mountAccountViews(locale,emailSubmit,googleLink,key=>{message(key,true);if(key==='Sign out before switching accounts.')$('retry').hidden=false},clearMatchingMessage,()=>void initAuth(),emailViewChanged);
const initialTheme=readTheme();
applyTheme(initialTheme,false);
const themeControl=mountTheme(locale,initialTheme,(value)=>{applyTheme(value,true);themeControl.setMode(value)});
const languageControl=mountLanguage(locale,setLocale);applyLocale();initAuth();
$('reload').onclick=async()=>{
 const button=$('reload');
 if(button.disabled)return;
 const epoch=sessionEpoch;
 button.disabled=true;
 button.setAttribute('aria-busy','true');
 try{await Promise.all([refresh(undefined,epoch),refreshAuthorizedClients(epoch)])}
 catch(e){showError(e)}
 finally{if(epoch===sessionEpoch){button.disabled=false;button.setAttribute('aria-busy','false')}}
};
