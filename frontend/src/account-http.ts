/** Only same-origin account requests. No tokens or credentials persisted, and no raw server error rendered. */
import type { EmailAuthAction, EmailAuthEntry, EmailAuthResult, VerifiedAccountIdentity } from './email-auth-contract'
export function canonicalOpaque(value:unknown):value is string {
  return typeof value==='string'&&/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(value)
}
export function validNewPassword(value:string):boolean {
  const chars=Array.from(value)
  return chars.length>=15&&chars.length<=256&&chars.every(c=>{const cp=c.codePointAt(0)!;return cp!==0&&(cp<0xD800||cp>0xDFFF)})&&new TextEncoder().encode(value).length<=1024
}
export type AccountFlow={entry:EmailAuthEntry;token:string|null;consent:string|null;fromLink:boolean}
export function captureAccountFlow(url:URL,replace:(path:string)=>void):AccountFlow {
  const path=url.pathname
  if(path==='/account/verify'||path==='/account/reset'){
    const values=new URLSearchParams(url.hash.slice(1)).getAll('token')
    // Never retain raw verification/reset token in browser history/query/hash.
    replace(path)
    const token=values.length===1&&canonicalOpaque(values[0])?values[0]:null
    return {entry:token?(path==='/account/verify'?'verify':'reset'):'invalid-link',token,consent:null,fromLink:true}
  }
  if(path==='/account/login'){
    const values=url.searchParams.getAll('consent_id')
    const consent=values.length===1&&canonicalOpaque(values[0])?values[0]:null
    // Preserve only the exact valid opaque consent context for a retry/reload.
    replace(path+(consent?'?consent_id='+encodeURIComponent(consent):''))
    return {entry:'login',token:null,consent,fromLink:false}
  }
  return {entry:'login',token:null,consent:null,fromLink:false}
}
export function readAccountCapabilities(session:unknown){
  const row=(session&&typeof session==='object'?session:{}) as Record<string,unknown>
  const enabled=row.mode==='oidc'&&row.email_login===true
  const registration=enabled&&row.account_registration===true
  const identity:VerifiedAccountIdentity|null=enabled&&row.authenticated===true&&(row.account_type==='email'||row.account_type==='google')
    ?{provider:row.account_type,googleLink:row.account_type==='email'&&row.google_link_available===true?'available':'unavailable'}
    :null
  const authorizedClients=row.mode==='oidc'&&row.authenticated===true&&row.authorized_clients===true
  return {enabled,registration,identity,authorizedClients}
}
async function jsonPost(path:string,body:Record<string,unknown>,signal:AbortSignal,csrf?:string){
  const headers:Record<string,string>={'Content-Type':'application/json','Accept':'application/json'}
  if(csrf)headers['X-AIC-CSRF']=csrf
  const response=await fetch(path,{method:'POST',headers,credentials:'same-origin',cache:'no-store',redirect:'error',signal,body:JSON.stringify(body)})
  const value=await response.json()
  return {status:response.status,value:value&&typeof value==='object'?value as Record<string,unknown>:{}}
}
export async function submitAccount(action:EmailAuthAction,flow:AccountFlow,registration:boolean,signal:AbortSignal):Promise<EmailAuthResult>{
  let path:string,body:Record<string,unknown>
  switch(action.kind){
    case 'login':path='/account/login';body={email:action.email,password:action.password};break
    case 'register':
    case 'reset-request':
      if(!registration)return {result:'error',reason:'unavailable'}
      path=action.kind==='register'?'/account/register':'/account/reset/request';body={email:action.email,locale:action.locale};break
    case 'verify':
    case 'reset':
      if(flow.entry!==action.kind||!canonicalOpaque(flow.token))return {result:'error',reason:'invalid_link'}
      if(!validNewPassword(action.password))return {result:'error',reason:'invalid_password'}
      path=action.kind==='verify'?'/account/verify':'/account/reset';body={token:flow.token,password:action.password};break
  }
  const {status,value}=await jsonPost(path,body,signal)
  if(action.kind==='login'&&status===200&&value.authenticated===true&&typeof value.csrf==='string'&&value.csrf.length>0&&value.csrf.length<=256)return {result:'authenticated'}
  if((action.kind==='register'||action.kind==='reset-request')&&status===202&&value.accepted===true)return {result:'accepted'}
  if((action.kind==='verify'||action.kind==='reset')&&status===200&&value.completed===true){flow.token=null;return {result:'completed'}}
  if(action.kind==='login'&&status===401&&value.error==='invalid_credentials')return {result:'error',reason:'invalid_credentials'}
  if(action.kind==='login'&&status===409&&value.error==='logout_before_account_switch')return {result:'error',reason:'account_switch_required'}
  if(status===429)return {result:'error',reason:'rate_limited'}
  if((action.kind==='verify'||action.kind==='reset')&&status===400){
    if(value.error==='invalid_or_expired_link')return {result:'error',reason:'invalid_link'}
    if(value.error==='invalid_password')return {result:'error',reason:'invalid_password'}
  }
  return {result:'error',reason:'unavailable'}
}
export function googleAuthorizationUrl(value:unknown):URL|null {
  if(typeof value!=='string'||value.length>8192)return null
  try{
    const url=new URL(value)
    if(url.protocol!=='https:'||url.hostname!=='accounts.google.com'||url.port||url.username||url.password||url.pathname!=='/o/oauth2/v2/auth'||url.hash)return null
    return url
  }catch{return null}
}
export async function linkGoogle(email:string,password:string,csrf:string,signal:AbortSignal){
  const {status,value}=await jsonPost('/account/link/google',{email,password},signal,csrf)
  if(status===200){const url=googleAuthorizationUrl(value.url);if(url)return {result:'redirecting' as const,url}}
  if(status===401&&value.error==='invalid_credentials')return {result:'invalid_credentials' as const}
  if(status===429)return {result:'rate_limited' as const}
  return {result:'unavailable' as const}
}
