import { computed, createApp, h, ref } from 'vue'
import { installerCommands } from './installer-commands'
import PairPanel from './PairPanel.vue'
import type { FullAccess } from './pairing-contract'
type OS = 'linux'|'windows'
export function mountPairPanel(initial:string,translate:(key:string)=>string,commands:Readonly<Record<OS,string>>,verify:(code:string)=>Promise<unknown>,approve:(code:string,selectedClientId?:string,access?:FullAccess)=>Promise<void>,copy:(command:string)=>Promise<boolean>,onError:(error:unknown)=>void,onValidationError:(key:string|null)=>void) {
  const locale=ref(initial), resetNonce=ref(0), localized=ref(false)
  const activeCommands=computed(()=>installerCommands(commands,location.origin,locale.value,localized.value))
  createApp({ setup:()=>()=>h(PairPanel,{locale:locale.value,resetNonce:resetNonce.value,translate,commands:activeCommands.value,verify,approve,copy,onError,onValidationError}) }).mount('#pair-panel')
  return { setLocale(value:string){locale.value=value},setLocalizedInstallers(value:boolean){localized.value=value===true},reset(){resetNonce.value++} }
}
