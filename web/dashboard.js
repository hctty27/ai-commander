'use strict';
const zh={
  "Beta": "测试版",
  "Language": "语言",
  "Sign out": "退出登录",
  "Connect to use AI Commander Remote MCP": "连接你的设备，开启远程 MCP",
  "Local development preview. Google and email OAuth are not enabled.": "本地开发预览，暂未启用 Google 或邮箱 OAuth。",
  "Local test owner credential": "本地测试凭据",
  "Continue": "继续",
  "The credential remains in this page’s memory and is not saved in the browser.": "凭据仅保留在当前页面内存中，不会保存到浏览器。",
  "Sign in with the verified owner account. This is a local development preview.": "请使用已验证的所有者账号登录。当前为本地开发预览。",
  "Sign in": "登录",
  "Sign in with test identity provider": "使用测试身份提供方登录",
  "Sign in with Google": "使用 Google 账号登录",
  "Workspace": "工作空间",
  "Your devices": "我的设备",
  "Connect your computers and use them with AI assistants.": "连接电脑，让 AI 助手直接协助你工作。",
  "Refresh": "刷新",
  "Registered devices": "已注册设备",
  "Manage the computers linked to your account.": "管理与你的账号关联的电脑。",
  "Pair a device": "配对设备",
  "Start the device agent. Enter the code displayed on your computer.": "启动设备客户端，输入电脑上显示的验证码。",
  "1. Install the client": "1. 安装客户端",
  "Run the command on the computer you want to connect, in an ordinary account without administrator or root privileges.": "在需要连接的电脑上，用普通账号运行命令，无需管理员或 root 权限。",
  "Operating system": "操作系统",
  "Paste into a Linux terminal.": "复制到 Linux 终端运行。",
  "Paste into ordinary 64-bit Windows PowerShell.": "复制到普通权限的 64 位 Windows PowerShell 运行。",
  "Installation command": "安装命令",
  "Copy command": "复制命令",
  "Copy the command from the field": "复制失败，请手动复制命令",
  "Preview: read-only access to the dedicated aic-allowed directory. Keep the terminal running to stay connected. Closing it takes the device offline. Automatic startup is separate.": "预览版：仅可读取专用 aic-allowed 目录。保持终端运行才能在线，关闭终端即离线。开机自启需另外设置。",
  "2. Verify the device": "2. 验证设备",
  "Enter the code displayed on your computer and confirm the device.": "输入电脑上显示的验证码并确认设备。",
  "Verification code": "验证码",
  "Device code": "设备验证码",
  "Verify": "验证",
  "Check this device": "确认此设备",
  "Authorize device": "授权设备",
  "Cancel": "取消",
  "Connect an AI assistant": "连接 AI 助手",
  "Use your own Remote MCP endpoint with ChatGPT, Claude or Codex.": "在 ChatGPT、Claude 或 Codex 中使用你的远程 MCP 地址。",
  "MCP server URL": "MCP 服务器地址",
  "Copy": "复制",
  "This preview uses a loopback address. Public deployment is not enabled.": "当前预览使用本地回环地址，未启用公网部署。",
  "Help": "帮助",
  "Compatibility status": "兼容性进度",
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
  "Stop remote access to {name}?": "确定停止对 {name} 的远程访问？",
  "Revoke access for {name}? A new pairing will be required.": "确定撤销 {name} 的访问权限？此设备需要重新配对。",
  "Device rejected disconnect": "设备拒绝断开连接",
  "Disconnect requested": "已请求断开连接",
  "Device revoked": "已撤销设备授权",
  "{count} device": "{count} 台设备",
  "{count} devices": "{count} 台设备",
  "No devices yet. Pair a device to get started.": "暂无设备，配对一台设备即可开始使用。",
  "Sign-out failed": "退出登录失败",
  "Signed out": "已退出登录",
  "Could not check sign-in status": "无法检查登录状态",
  "Copied": "已复制",
  "Copy the URL from the field": "复制失败，请手动复制地址",
  "Authorized. Waiting for the device to connect.": "设备已授权，正在等待连接。",
  "Sign in first": "请先登录",
  "Unexpected response": "服务器返回了非预期响应",
  "Request failed: {status}": "请求失败（HTTP {status}）",
  "Request failed. Please try again.": "操作失败，请重试。",
  "Sign in with the verified owner account.": "请使用已验证的所有者账号登录。",
  "Copy this URL when adding a remote MCP connector.": "添加远程 MCP 连接器时，复制此地址。"
};
const installCommands=Object.freeze({linux:"(set -eu; umask 077; f=$(mktemp); trap 'rm -f -- \"$f\"' EXIT; curl -fLSs --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 60 -o \"$f\" https://ai-commander.hcsi.cc/install/v0.1.0-preview.1/linux.sh; printf '%s  %s\\n' 'cbd10d02462fee4c736ab88bbf733b61717c6b8e8c20a6767f8099c3439ed360' \"$f\" | sha256sum -c; sh \"$f\")",windows:"& { $ErrorActionPreference = 'Stop'; $d = Join-Path $env:TEMP ('aic-' + [guid]::NewGuid()); New-Item -ItemType Directory -Path $d | Out-Null; $f = Join-Path $d 'install.ps1'; try { Invoke-WebRequest -UseBasicParsing -Uri 'https://ai-commander.hcsi.cc/install/v0.1.0-preview.1/windows.ps1' -OutFile $f -TimeoutSec 60; $sha=[Security.Cryptography.SHA256]::Create(); try { $s=[IO.File]::OpenRead($f); try { $h=[BitConverter]::ToString($sha.ComputeHash($s)).Replace('-','') } finally { $s.Dispose() } } finally { $sha.Dispose() }; if ($h -ine 'dde4b5f8bbfffb9087c1111fb033b86faaeaf49ad9a98522ab232bb5c680d367') { throw 'Installer hash mismatch' }; & $f } finally { Remove-Item -LiteralPath $d -Recurse -Force } }"});
let installOS='linux';
function selectInstallOS(os){
 installOS=os;
 $('install-linux').setAttribute('aria-pressed',String(os==='linux'));
 $('install-windows').setAttribute('aria-pressed',String(os==='windows'));
 const hint=$('install-hint');
 hint.dataset.i18n=os==='linux'?'Paste into a Linux terminal.':'Paste into ordinary 64-bit Windows PowerShell.';
 hint.textContent=t(hint.dataset.i18n);
 $('install-command').textContent=installCommands[os];
}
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
 $('lang-en').setAttribute('aria-pressed',String(locale==='en'));
 $('lang-zh').setAttribute('aria-pressed',String(locale==='zh-CN'));
 if(loggedIn())renderDevices();
 if(lastMessage)$('message').textContent=t(lastMessage.key,lastMessage.values);
}
function setLocale(next){locale=next;try{localStorage.setItem(LOCALE_KEY,next)}catch{}applyLocale()}
class UiError extends Error{constructor(key,values={}){super(key);this.key=key;this.values=values}}
function showError(error){message(error instanceof UiError?error.key:'Request failed. Please try again.',true,error instanceof UiError?error.values:{})}

const $=id=>document.getElementById(id);let owner='',csrf='',mode='loading',verified=null,noticeTimer=null,refreshTimer=null;
const el=(tag,text,klass)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=text;if(klass)n.className=klass;return n};
function message(key,error=false,values={}){const n=$('message');lastMessage={key,values};n.textContent=t(key,values);n.classList.toggle('error',error);clearTimeout(noticeTimer);noticeTimer=setTimeout(()=>{n.textContent='';lastMessage=null},3500)}
function loggedIn(){return mode==='oidc'?Boolean(csrf):mode==='local'&&Boolean(owner)}
async function request(path,method='GET',body){
 if(!loggedIn())throw new UiError('Sign in first');
 const headers=mode==='oidc'?(method==='GET'?{}:{'X-AIC-CSRF':csrf}):{Authorization:`Bearer ${owner}`};
 const opts={method,headers,cache:'no-store',credentials:mode==='oidc'?'same-origin':'omit'};
 if(body!==undefined){opts.headers['Content-Type']='application/json';opts.body=JSON.stringify(body)}
 const res=await fetch(path,opts);let data;try{data=await res.json()}catch{throw new UiError('Unexpected response')}
 if(!res.ok){if(res.status===401&&mode==='oidc')resetSession();throw new UiError('Request failed: {status}',{status:res.status})}
 return data
}
function button(label,klass,action){let b=el('button',t(label),klass);b.onclick=async()=>{b.disabled=true;try{await action()}catch(e){showError(e)}finally{b.disabled=false}};return b}
// Checked against the published GitHub release; updated only after a new
// release is actually published. No external queries or automatic upgrades.
const publishedReleases=Object.freeze({Preview:'v0.1.0-preview.1',Stable:null});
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
function deviceRelease(d){
 const tag=d.status==='online'?parseReleaseTag(d.release_version):null;
 const box=el('div',undefined,'row-version');
 if(!tag){box.append(el('span',t('Version not reported'),'version-label'));return box}
 box.append(el('span',t('Device-reported {version} · {channel}',{version:d.release_version,channel:t(tag.channel)}),'version-label'));
 // Never recommend an upgrade across stable/preview channels or guess
 // the release order of other pre-release channels.
 const publishedRelease=publishedReleases[tag.channel];
 const published=parseReleaseTag(publishedRelease);
 if(tag.channel==='Stable'&&!published){
  box.append(el('span',t('No stable release listed'),'version-status'));
 }else if(published?.channel===tag.channel){
  const order=compareReleaseTags(tag,published),preview=tag.channel==='Preview';
  if(order<0){
   const link=el('a',t(preview?'Preview update available: {version}':'Stable update available: {version}',{version:publishedRelease}),'version-update');
   link.href='https://github.com/hctty27/ai-commander/releases/tag/'+publishedRelease;
   box.append(link,el('span',t('Manual upgrade only'),'version-status'));
  }else{
   const label=preview?(order===0?'Matches published preview':'Newer than the published preview'):(order===0?'Matches published stable version':'Newer than the published stable version');
   box.append(el('span',t(label),'version-status'));
  }
 }
 return box;
}
function rowDevice(d){const row=el('div',undefined,'row'),info=el('div',undefined,'row-info');info.append(el('div',d.device_name,'row-name'),el('div',d.id,'row-id'),deviceRelease(d));const badge=el('span',t(d.status==='online'?'Online':'Offline'),`badge ${d.status==='online'?'online':''}`);const actions=el('div',undefined,'inline');if(d.status==='online'){actions.append(button('Disconnect','ghost',async()=>{if(!confirm(t('Stop remote access to {name}?',{name:d.device_name})))return;const result=await request('/device/disconnect','POST',{device_id:d.id});if(result.isError)throw new UiError('Device rejected disconnect');message('Disconnect requested');await refresh()}))}actions.append(button('Revoke','danger',async()=>{if(!confirm(t('Revoke access for {name}? A new pairing will be required.',{name:d.device_name})))return;await request('/device/revoke','POST',{device_id:d.id});message('Device revoked');await refresh()}));row.append(info,badge,actions);return row}
function renderDevices(){const d=devices;$('device-count').textContent=t(d.length===1?'{count} device':'{count} devices',{count:d.length});$('device-rows').replaceChildren(...(d.length?d.map(rowDevice):[el('p',t('No devices yet. Pair a device to get started.'),'empty')]))}
async function refresh(){if(!loggedIn())return;const d=await request('/devices');if(!loggedIn())return;devices=d;renderDevices()}
function resetSession(){owner='';csrf='';verified=null;devices=[];clearInterval(refreshTimer);$('app').hidden=true;$('signin').hidden=false;$('signout').hidden=true;$('device-rows').replaceChildren();$('pair-confirm').hidden=true;$('pair-code').value='';}
async function enterDashboard(){await refresh();$('signin').hidden=true;$('app').hidden=false;$('signout').hidden=false;$('endpoint').value=location.origin+'/mcp';const local=['localhost','127.0.0.1','[::1]'].includes(location.hostname);$('endpoint-notice').dataset.i18n=local?'This preview uses a loopback address. Public deployment is not enabled.':'Copy this URL when adding a remote MCP connector.';$('endpoint-notice').textContent=t($('endpoint-notice').dataset.i18n);clearInterval(refreshTimer);refreshTimer=setInterval(()=>{if(!document.hidden)refresh().catch(e=>showError(e))},5000)}
$('signin-form').onsubmit=async e=>{e.preventDefault();if(mode!=='local')return;owner=$('credential').value;$('credential').value='';try{await enterDashboard()}catch(err){resetSession();showError(err)}};
$('signout').onclick=async()=>{try{if(mode==='oidc'){const response=await fetch('/signin/logout',{method:'POST',credentials:'same-origin',cache:'no-store',body:new URLSearchParams({csrf,consent_id:''})});if(!response.ok)throw new UiError('Sign-out failed')}resetSession();message('Signed out')}catch(e){showError(e)}};
async function initAuth(){
 try{
    const response=await fetch('/admin/session',{cache:'no-store',credentials:'same-origin'});if(!response.ok)throw new UiError('Could not check sign-in status');
    const session=await response.json();mode=session.mode;
    $('local-auth').hidden=mode!=='local';$('oidc-auth').hidden=mode!=='oidc';
    if(mode==='oidc'){const notice=$('oidc-auth').querySelector('.notice');notice.dataset.i18n=session.mock?'Sign in with the verified owner account. This is a local development preview.':'Sign in with the verified owner account.';notice.textContent=t(notice.dataset.i18n);$('oidc-link').dataset.i18n=session.mock?'Sign in with test identity provider':'Sign in with Google';$('oidc-link').textContent=t($('oidc-link').dataset.i18n);if(session.authenticated){csrf=session.csrf;await enterDashboard()}}
 }catch(e){resetSession();showError(e)}
}
$('install-linux').onclick=()=>selectInstallOS('linux');
$('install-windows').onclick=()=>selectInstallOS('windows');
$('copy-install').onclick=async()=>{try{await navigator.clipboard.writeText(installCommands[installOS]);message('Copied')}catch{message('Copy the command from the field',true)}};
selectInstallOS('linux');
$('lang-en').onclick=()=>setLocale('en');$('lang-zh').onclick=()=>setLocale('zh-CN');applyLocale();initAuth();
$('reload').onclick=()=>refresh().catch(e=>showError(e));$('copy-endpoint').onclick=()=>navigator.clipboard.writeText($('endpoint').value).then(()=>message('Copied'),()=>message('Copy the URL from the field',true));
$('pair-form').onsubmit=async e=>{e.preventDefault();try{const code=$('pair-code').value.trim().toUpperCase();verified=await request('/device/verify','POST',{user_code:code});$('pair-name').textContent=`${verified.device_name} · ${verified.user_code}`;$('pair-confirm').hidden=false}catch(err){verified=null;$('pair-confirm').hidden=true;showError(err)}};
$('pair-cancel').onclick=()=>{verified=null;$('pair-confirm').hidden=true};$('pair-approve').onclick=async()=>{if(!verified)return;const code=verified.user_code;verified=null;$('pair-confirm').hidden=true;try{await request('/device/approve','POST',{user_code:code});$('pair-code').value='';message('Authorized. Waiting for the device to connect.');await refresh()}catch(e){showError(e)}};
