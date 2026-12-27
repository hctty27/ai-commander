export const FULL_ACCOUNT = 'full_current_account_v1' as const
export const FULL_ROOT = 'full_linux_root_v1' as const
export type FullAccess = typeof FULL_ACCOUNT | typeof FULL_ROOT
export type LegacyVerification = { device_name:string; user_code:string; requested_access?:undefined }
export type EligibleClient = { client_id:string; client_name_unverified:string; active_redirect_uris:string[] }
export type FullVerification = { device_name:string; user_code:string; requested_access:FullAccess; eligible_clients:EligibleClient[]; selected_client_id:string|null }
export type Verified = LegacyVerification | FullVerification
export function readVerification(value:unknown):Verified {
  if (!value || typeof value!=='object') throw new Error('Invalid pair verification')
  const data=value as Record<string,unknown>
  if(typeof data.device_name!=='string'||typeof data.user_code!=='string')throw new Error('Invalid pair verification')
  const base={device_name:data.device_name,user_code:data.user_code}
  if(data.requested_access===undefined){
    if('eligible_clients' in data||'selected_client_id' in data)throw new Error('Incomplete pair verification')
    return base
  }
  if((data.requested_access!==FULL_ACCOUNT&&data.requested_access!==FULL_ROOT)||!Array.isArray(data.eligible_clients)||!(data.selected_client_id===null||typeof data.selected_client_id==='string'))throw new Error('Invalid full-account verification')
  const ids=new Set<string>()
  const clients:EligibleClient[]=data.eligible_clients.map(value=>{
    if(!value||typeof value!=='object')throw new Error('Invalid eligible client')
    const row=value as Record<string,unknown>
    if(typeof row.client_id!=='string'||!row.client_id||ids.has(row.client_id)||typeof row.client_name_unverified!=='string'||!Array.isArray(row.active_redirect_uris)||!row.active_redirect_uris.every(uri=>typeof uri==='string'))throw new Error('Invalid eligible client')
    ids.add(row.client_id)
    return {client_id:row.client_id,client_name_unverified:row.client_name_unverified,active_redirect_uris:row.active_redirect_uris as string[]}
  })
  return {...base,requested_access:data.requested_access,eligible_clients:clients,selected_client_id:data.selected_client_id}
}
