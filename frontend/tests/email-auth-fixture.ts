/** Isolated synthetic test entry. Never imported by production dashboard. */
import { createApp, h, ref } from 'vue'
import '../src/dashboard.css'
import '../src/components.css'
import Observatory from '../src/Observatory.vue'
import EmailAuthPanel from '../src/EmailAuthPanel.vue'
import AccountPanel from '../src/AccountPanel.vue'
import { emailAuthText } from '../src/email-auth-copy'
import type { EmailAuthEntry, EmailAuthAction, EmailAuthResult, VerifiedAccountIdentity } from '../src/email-auth-contract'
const locale=ref(document.documentElement.lang),entry=ref<EmailAuthEntry>('login'),revision=ref(0)
const calls:EmailAuthAction[]=[]
const identity=ref<VerifiedAccountIdentity|null>(null),linkCalls:{email:string;password:string}[]=[]
let linkReply:'redirecting'|'invalid_credentials'|'rate_limited'|'unavailable'='invalid_credentials'
let hold:(()=>void)|undefined,delay=false,reply:EmailAuthResult={result:'accepted'},active=false
const message=document.getElementById('message')!
let key=''
function report(value:string){key=value;message.textContent=emailAuthText(locale.value,value);message.classList.add('error')}
function clearReport(value:string){if(value===key){key='';message.textContent='';message.classList.remove('error')}}
const fixture={
  calls,linkCalls, setAccount(value:VerifiedAccountIdentity|null){identity.value=value;const signin=document.querySelector('.signin') as HTMLElement;signin.hidden=Boolean(value);message.textContent=''},
  linkReply(value:typeof linkReply){linkReply=value},
  setEntry(value:EmailAuthEntry){entry.value=value;revision.value++;active=false;message.textContent='';},
  reply(value:EmailAuthResult){reply=value},
  hold(){delay=true},
  release(){hold?.();hold=undefined;delay=false},
  get active(){return active},
  setLocale(value:string){locale.value=value;document.documentElement.lang=value;if(key)message.textContent=emailAuthText(value,key)}
}
Object.defineProperty(window,'__emailFixture',{value:fixture})
createApp({setup:()=>()=>h(EmailAuthPanel,{
  locale:locale.value,entry:entry.value,revision:revision.value,report,clearReport,
  submit:async(action:EmailAuthAction)=>{
    // Only synthetic fixture data. No fetch, cookie, storage, or actual account operations.
    calls.push(action)
    if(delay)await new Promise<void>(resolve=>{hold=resolve})
    return reply
  },
  authenticated:()=>{active=true}
})}).mount('#email-fixture-root')
createApp({setup:()=>()=>identity.value?h(AccountPanel,{locale:locale.value,identity:identity.value,report,clearReport,link:async(email,password)=>{linkCalls.push({email,password});return linkReply}}):null}).mount('#account-fixture-root')
createApp(Observatory).mount('#scene')
