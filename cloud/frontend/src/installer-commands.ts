type OS='linux'|'windows'
/** Only a server-advertised fixed locale route on the current safe HTTPS origin.
 * Legacy servers retain their exact prior install addresses. Never accept a
 * server-supplied script URL, shell metacharacter, or arbitrary locale segment.
 */
export function installerCommands(legacy:Readonly<Record<OS,string>>,origin:string,locale:string,enabled:boolean):Readonly<Record<OS,string>>{
  if(!enabled)return legacy
  let safe:URL
  try{safe=new URL(origin)}catch{return legacy}
  if(safe.origin!==origin||safe.protocol!=='https:'||safe.username||safe.password||
    !/^(?:[a-z0-9.-]+|\[[0-9a-f:.]+\])$/i.test(safe.hostname))return legacy
  const language=locale==='zh-CN'?'zh':'en'
  const path=origin+'/install/'+language+'/'
  return Object.freeze({linux:'curl -fsSL '+path+'linux.sh | sh',windows:'irm '+path+'windows.ps1 | iex'})
}
