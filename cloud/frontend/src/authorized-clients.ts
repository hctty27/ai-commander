import { createApp, h, ref } from 'vue'
import AuthorizedClientsPanel from './AuthorizedClientsPanel.vue'
import type { AuthorizedClient } from './authorized-clients-contract'
type Status='loading'|'ready'|'error'
export function mountAuthorizedClients(initial:string,translate:(key:string,values?:Record<string,unknown>)=>string,refresh:()=>void,revoke:(client:AuthorizedClient)=>Promise<void>){
 const locale=ref(initial),rows=ref<AuthorizedClient[]>([]),status=ref<Status>('loading'),epoch=ref(0)
 createApp({setup:()=>()=>h(AuthorizedClientsPanel,{rows:rows.value,locale:locale.value,status:status.value,epoch:epoch.value,translate,refresh,revoke})}).mount('#authorized-client-rows')
 return {setLocale(value:string){locale.value=value},update(value:AuthorizedClient[],next:Status,current:number){epoch.value=current;rows.value=value;status.value=next}}
}
