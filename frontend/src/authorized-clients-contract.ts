export type AuthorizedClient={client_id:string;client_name_unverified:string;active_redirect_uris:string[];authorized_at:number|null}
export function readAuthorizedClients(value:unknown):AuthorizedClient[]{
  const data=value as Record<string,unknown>|null
  if(!data||!Array.isArray(data.clients))throw new Error('Invalid client list')
  const seen=new Set<string>()
  return data.clients.map((candidate:unknown)=>{
    const row=candidate as Record<string,unknown>|null
    if(!row||typeof row.client_id!=='string'||!row.client_id||seen.has(row.client_id)||typeof row.client_name_unverified!=='string'||!Array.isArray(row.active_redirect_uris)||!row.active_redirect_uris.every(x=>typeof x==='string')||!(row.authorized_at===null||(typeof row.authorized_at==='number'&&Number.isSafeInteger(row.authorized_at)&&row.authorized_at>=0&&row.authorized_at<=8640000000000)))throw new Error('Invalid client row')
    seen.add(row.client_id)
    return {client_id:row.client_id,client_name_unverified:row.client_name_unverified,active_redirect_uris:row.active_redirect_uris as string[],authorized_at:row.authorized_at as number|null}
  })
}
