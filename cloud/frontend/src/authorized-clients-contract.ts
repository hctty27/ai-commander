export type GrantFamily={id:string;redirect_uri:string;expires_at:number}
export type AuthorizedClient={client_id:string;client_name_unverified:string;active_redirect_uris:string[];authorized_at:number|null;expires_at:number|null;grant_families:GrantFamily[]}
export function readAuthorizedClients(value:unknown):AuthorizedClient[]{
  const data=value as Record<string,unknown>|null
  if(!data||!Array.isArray(data.clients))throw new Error('Invalid client list')
  const seen=new Set<string>()
  return data.clients.map((candidate:unknown)=>{
    const row=candidate as Record<string,unknown>|null
    if(!row||typeof row.client_id!=='string'||!row.client_id||seen.has(row.client_id)||typeof row.client_name_unverified!=='string'||!Array.isArray(row.active_redirect_uris)||!row.active_redirect_uris.every(x=>typeof x==='string')||!(row.authorized_at===null||(typeof row.authorized_at==='number'&&Number.isSafeInteger(row.authorized_at)&&row.authorized_at>=0&&row.authorized_at<=8640000000000)))throw new Error('Invalid client row')
    const validTime=(x:unknown):x is number=>typeof x==='number'&&Number.isSafeInteger(x)&&x>=0&&x<=8640000000000
    const rawFamilies=row.grant_families??[]
    if(!Array.isArray(rawFamilies)||!(row.expires_at===undefined||row.expires_at===null||validTime(row.expires_at)))throw new Error('Invalid authorization expiry')
    const ids=new Set<string>()
    const families:GrantFamily[]=rawFamilies.map(item=>{
      if(!item||typeof item.id!=='string'||!(/^[A-Za-z0-9+/]{43}=$/.test(item.id))||ids.has(item.id)||typeof item.redirect_uri!=='string'||!(row.active_redirect_uris as string[]).includes(item.redirect_uri)||!validTime(item.expires_at))throw new Error('Invalid authorization family')
      ids.add(item.id);return {id:item.id,redirect_uri:item.redirect_uri,expires_at:item.expires_at}
    })
    const expiry=families.length?Math.max(...families.map(f=>f.expires_at)):null
    if((row.expires_at??null)!==expiry)throw new Error('Invalid authorization expiry')
    seen.add(row.client_id)
    return {client_id:row.client_id,client_name_unverified:row.client_name_unverified,active_redirect_uris:row.active_redirect_uris as string[],authorized_at:row.authorized_at as number|null,expires_at:expiry,grant_families:families}
  })
}
