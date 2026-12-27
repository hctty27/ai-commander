import { createApp, h, ref } from 'vue'
import PairPanel from './PairPanel.vue'
type OS = 'linux'|'windows'
type Verified = { device_name:string; user_code:string }
export function mountPairPanel(initial:string,translate:(key:string)=>string,commands:Readonly<Record<OS,string>>,verify:(code:string)=>Promise<Verified>,approve:(code:string)=>Promise<void>,copy:(command:string)=>Promise<void>,onError:(error:unknown)=>void) {
  const locale=ref(initial), resetNonce=ref(0)
  createApp({ setup:()=>()=>h(PairPanel,{locale:locale.value,resetNonce:resetNonce.value,translate,commands,verify,approve,copy,onError}) }).mount('#pair-panel')
  return { setLocale(value:string){locale.value=value},reset(){resetNonce.value++} }
}
