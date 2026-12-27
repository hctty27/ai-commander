<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, watch } from 'vue'
import type { EmailAuthEntry, EmailAuthAction, EmailAuthSubmit } from './email-auth-contract'
import { emailAuthText } from './email-auth-copy'
import { validNewPassword } from './account-http'
import './email-auth.css'
type View=EmailAuthEntry|'register'|'reset-request'|'check-register'|'check-reset'|'verified'|'reset-done'
type Field='email'|'password'|'confirm'
const props=defineProps<{
  locale:string; entry:EmailAuthEntry; revision:number; submit:EmailAuthSubmit;
  report:(key:string)=>void; clearReport:(key:string)=>void; authenticated:()=>void;
  allowRegistration?:boolean; allowReset?:boolean; headingLevel?:'h1'|'h2'; onViewChange?:(view:View)=>void;
}>()
const view=ref<View>(props.entry),email=ref(''),password=ref(''),confirmPassword=ref('')
const invalid=ref<{field:Field;key:string}|null>(null),pending=ref(false),revealed=ref(false)
const heading=ref<HTMLElement|null>(null),emailField=ref<HTMLInputElement|null>(null),passwordField=ref<HTMLInputElement|null>(null),confirmField=ref<HTMLInputElement|null>(null)
const t=(key:string)=>emailAuthText(props.locale,key)
const fields=computed(()=>({
  email:['login','register','reset-request'].includes(view.value),
  password:['login','verify','reset'].includes(view.value),
  confirm:['verify','reset'].includes(view.value)
}))
const isStatus=computed(()=>['check-register','check-reset','verified','reset-done','invalid-link'].includes(view.value))
const title=computed(()=>({
  'invalid-link':'This link is invalid or has expired.',login:'Sign in with email',register:'Create an account','reset-request':'Reset your password',verify:'Create your password',reset:'Reset your password',
  'check-register':'Check your email','check-reset':'Check your email',verified:'Account created','reset-done':'Your password has been reset'
}[view.value]))
const submitLabel=computed(()=>({
  'invalid-link':'Back to sign in',login:'Sign in with email',register:'Send verification email','reset-request':'Send reset email',verify:'Set password',reset:'Save new password',
  'check-register':'Back to sign in','check-reset':'Back to sign in',verified:'Back to sign in','reset-done':'Back to sign in'
}[view.value]))
const statusCopy=computed(()=>({
  'check-register':['If the address is eligible, a verification email will arrive shortly.','Use the link in the email to finish creating your account.'],
  'check-reset':['If the address is eligible, a password reset email will arrive shortly.','Use the link in the email to choose a new password.'],
  verified:['Sign in with your email and password.'], 'reset-done':['Sign in with your email and password.']
}[view.value as 'check-register'|'check-reset'|'verified'|'reset-done']??[]))
let generation=0
function clearPasswords(){password.value='';confirmPassword.value='';revealed.value=false}
function clearInvalid(){if(invalid.value)props.clearReport(invalid.value.key);invalid.value=null}
async function change(next:View){generation++;pending.value=false;clearInvalid();clearPasswords();if(next==='login'||['check-register','check-reset','verified','reset-done'].includes(next))email.value='';view.value=next;props.onViewChange?.(next);await nextTick();heading.value?.focus({preventScroll:true})}
watch(()=>[props.entry,props.revision],()=>{email.value='';void change(props.entry)})
onUnmounted(()=>{generation++;clearPasswords();email.value=''})
function edit(field:Field){if(invalid.value?.field===field||(field==='password'&&invalid.value?.field==='confirm'))clearInvalid()}
async function fieldError(field:Field,key:string){
  clearInvalid();invalid.value={field,key};await nextTick()
  ;({email:emailField,password:passwordField,confirm:confirmField}[field]).value?.focus()
  props.report(key)
}
function bad(field:Field){return invalid.value?.field===field}
async function perform(){
  if(pending.value||isStatus.value)return
  clearInvalid()
  const normalized=email.value.trim()
  if(fields.value.email&&(!normalized||emailField.value?.validity.typeMismatch)){await fieldError('email','Enter a valid email address.');return}
  if(fields.value.password&&!password.value){await fieldError('password',view.value==='login'?'Enter your password.':'Enter your new password.');return}
  if(fields.value.confirm&&!validNewPassword(password.value)){await fieldError('password','Use 15–256 characters for your password.');return}
  if(fields.value.confirm&&confirmPassword.value!==password.value){await fieldError('confirm','Passwords must match.');return}
  const mode=view.value,rev=++generation
  const locale=props.locale==='zh-CN'?'zh-CN':'en'
  let action:EmailAuthAction
  if(mode==='login')action={kind:'login',email:normalized,password:password.value}
  else if(mode==='register'||mode==='reset-request')action={kind:mode,email:normalized,locale}
  else if(mode==='verify'||mode==='reset')action={kind:mode,password:password.value}
  else return
  pending.value=true
  try{
    const result=await props.submit(action)
    if(rev!==generation)return
    if(result.result==='error'){
      const safe={invalid_credentials:'Email or password is incorrect.',invalid_link:'This link is invalid or has expired.',invalid_password:'Use 15–256 characters for your password.',account_switch_required:'Sign out before switching accounts.',rate_limited:'Too many attempts. Please try again later.',unavailable:'Request failed. Please try again.'}[result.reason]
      props.report(safe??'Request failed. Please try again.')
      return
    }
    if(mode==='login'&&result.result==='authenticated'){clearPasswords();email.value='';props.authenticated();return}
    if(mode==='register'&&result.result==='accepted'){await change('check-register');return}
    if(mode==='reset-request'&&result.result==='accepted'){await change('check-reset');return}
    if(mode==='verify'&&result.result==='completed'){await change('verified');return}
    if(mode==='reset'&&result.result==='completed'){await change('reset-done');return}
    props.report('Request failed. Please try again.')
  }catch{if(rev===generation)props.report('Request failed. Please try again.')}
  finally{if(rev===generation){clearPasswords();pending.value=false}}
}
</script>
<template>
  <section class="email-auth" aria-labelledby="email-auth-title" :aria-busy="pending">
    <component :is="headingLevel??'h2'" ref="heading" id="email-auth-title" tabindex="-1">{{ t(title) }}</component>
    <template v-if="isStatus">
      <div v-if="view!=='invalid-link'" class="email-auth-status" role="status">
        <svg class="icon" aria-hidden="true" viewBox="0 0 24 24"><rect x="3" y="5" width="18" height="14" rx="3"/><path d="m4 7 8 6 8-6"/></svg>
        <p v-for="line in statusCopy" :key="line">{{ t(line) }}</p>
      </div>
      <button type="button" class="primary email-submit" @click="change('login')">{{ t('Back to sign in') }}</button>
    </template>
    <template v-else>
      <form class="email-auth-form" novalidate @submit.prevent="perform">
        <div v-if="fields.email" class="email-auth-field">
          <label for="account-email">{{ t('Email address') }}</label>
          <input id="account-email" ref="emailField" v-model="email" type="email" autocomplete="email" autocapitalize="none" spellcheck="false" :disabled="pending" required :aria-invalid="bad('email')" :aria-describedby="bad('email')?'email-auth-error':undefined" @input="edit('email')">
        </div>
        <div v-if="fields.password" class="email-auth-field">
          <label for="account-password">{{ t(view==='login'?'Password':'New password') }}</label>
          <div class="credential-field">
            <input id="account-password" ref="passwordField" v-model="password" :type="revealed?'text':'password'" :autocomplete="view==='login'?'current-password':'new-password'" :disabled="pending" required :aria-invalid="bad('password')" :aria-describedby="bad('password')?'email-auth-error':undefined" @input="edit('password')">
            <button type="button" class="quiet email-reveal" :aria-label="t(revealed?'Hide password':'Show password')" :aria-pressed="revealed" :disabled="pending" @click="revealed=!revealed">
              <svg aria-hidden="true" class="icon" viewBox="0 0 24 24"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/><path v-if="revealed" d="m3 3 18 18"/></svg>
            </button>
          </div>
        </div>
        <div v-if="fields.confirm" class="email-auth-field">
          <label for="account-confirm-password">{{ t('Confirm password') }}</label>
          <input id="account-confirm-password" ref="confirmField" v-model="confirmPassword" :type="revealed?'text':'password'" autocomplete="new-password" :disabled="pending" required :aria-invalid="bad('confirm')" :aria-describedby="bad('confirm')?'email-auth-error':undefined" @input="edit('confirm')">
        </div>
        <p v-if="invalid" id="email-auth-error" class="field-error">{{ t(invalid.key) }}</p>
        <button class="primary email-submit" type="submit" :disabled="pending"><span v-if="pending" class="loading-ring" aria-hidden="true"></span>{{ t(pending?'Please wait…':submitLabel) }}</button>
      </form>
      <div v-if="view==='login'" class="email-auth-nav">
        <button v-if="allowRegistration!==false" type="button" class="quiet" :disabled="pending" @click="change('register')">{{ t('Create an account') }}</button>
        <button v-if="allowReset!==false" type="button" class="quiet" :disabled="pending" @click="change('reset-request')">{{ t('Forgot password?') }}</button>
      </div>
      <button v-else class="quiet email-back" type="button" :disabled="pending" @click="change('login')">{{ t('Back to sign in') }}</button>
    </template>
  </section>
</template>
