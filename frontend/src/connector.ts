import { createApp, h, ref } from 'vue'
import ConnectorPanel from './ConnectorPanel.vue'
export function mountConnector(initial:string,translate:(key:string)=>string,copy:(endpoint:string)=>Promise<boolean>){
  const locale=ref(initial),endpoint=ref(''),local=ref(true)
  createApp({setup:()=>()=>h(ConnectorPanel,{locale:locale.value,endpoint:endpoint.value,local:local.value,translate,copy})}).mount('#connector-panel')
  return {setLocale(value:string){locale.value=value},show(url:string,isLocal:boolean){endpoint.value=url;local.value=isLocal}}
}
