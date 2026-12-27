import { createApp, h, ref } from 'vue'
import ThemeMenu from './ThemeMenu.vue'
type Locale = 'en' | 'zh-CN'
type Theme = 'system' | 'light' | 'dark'
const KEY = 'ai-commander.dashboard.theme'
export function readTheme(): Theme {
  try { const value=localStorage.getItem(KEY); if(value==='light'||value==='dark')return value } catch {}
  return 'system'
}
export function applyTheme(value: Theme,persist: boolean) {
  if(value==='system')document.documentElement.removeAttribute('data-theme')
  else document.documentElement.dataset.theme=value
  if(persist)try { if(value==='system')localStorage.removeItem(KEY); else localStorage.setItem(KEY,value) } catch {}
}
export function mountTheme(initialLocale: Locale, initialMode: Theme, change: (value: Theme)=>void) {
  const locale=ref(initialLocale), mode=ref(initialMode)
  createApp({ setup: ()=>()=>h(ThemeMenu,{locale:locale.value,mode:mode.value,onChange:change}) }).mount('#theme-root')
  return {setLocale:(value:Locale)=>{locale.value=value},setMode:(value:Theme)=>{mode.value=value}}
}
