export const FULL_ACCOUNT = 'full_current_account_v1' as const
export const FULL_ROOT = 'full_linux_root_v1' as const
export type FullAccess = typeof FULL_ACCOUNT | typeof FULL_ROOT
export type LegacyVerification = { device_name:string; user_code:string; requested_access?:undefined }
export type FullVerification = { device_name:string; user_code:string; requested_access:FullAccess }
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
  if((data.requested_access!==FULL_ACCOUNT&&data.requested_access!==FULL_ROOT)||'eligible_clients' in data||'selected_client_id' in data)throw new Error('Invalid full-account verification')
  return {...base,requested_access:data.requested_access}
}
