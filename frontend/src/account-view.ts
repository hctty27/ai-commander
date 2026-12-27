import { createApp, h, ref } from 'vue'
import EmailAuthPanel from './EmailAuthPanel.vue'
import AccountPanel from './AccountPanel.vue'
import type { EmailAuthEntry, EmailAuthSubmit, GoogleLinkSubmit, VerifiedAccountIdentity } from './email-auth-contract'
export function mountAccountViews(initial:string,submit:EmailAuthSubmit,link:GoogleLinkSubmit,report:(key:string)=>void,clearReport:(key:string)=>void,authenticated:()=>void,onViewChange:(view:string)=>void){
  const locale=ref(initial),entry=ref<EmailAuthEntry>('login'),revision=ref(0),enabled=ref(false),registration=ref(false),identity=ref<VerifiedAccountIdentity|null>(null)
  createApp({setup:()=>()=>enabled.value?h(EmailAuthPanel,{locale:locale.value,entry:entry.value,revision:revision.value,allowRegistration:registration.value,allowReset:registration.value,headingLevel:'h1',submit,report,clearReport,authenticated,onViewChange}):null}).mount('#email-auth-root')
  createApp({setup:()=>()=>identity.value?h(AccountPanel,{locale:locale.value,identity:identity.value,link,report,clearReport}):null}).mount('#account-root')
  return {
    setLocale(value:string){locale.value=value},
    show(show:boolean,canRegister:boolean,start:EmailAuthEntry){enabled.value=show;registration.value=canRegister;entry.value=start;revision.value++},
    setIdentity(value:VerifiedAccountIdentity|null){identity.value=value}
  }
}
