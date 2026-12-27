import { createApp, h, ref } from 'vue'
import LanguageMenu from './LanguageMenu.vue'
type Locale = 'en' | 'zh-CN'
export function mountLanguage(initial: Locale, change: (value: Locale) => void) {
  const locale = ref(initial)
  createApp({ setup: () => () => h(LanguageMenu, { locale: locale.value, onChange: change }) }).mount('#language-root')
  return { setLocale: (value: Locale) => { locale.value = value } }
}
