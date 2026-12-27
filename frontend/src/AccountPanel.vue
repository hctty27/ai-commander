<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, watch } from 'vue'
import type { VerifiedAccountIdentity, GoogleLinkSubmit } from './email-auth-contract'
import { emailAuthText } from './email-auth-copy'
import './email-auth.css'
const props=defineProps<{locale:string;identity:VerifiedAccountIdentity;link:GoogleLinkSubmit;report:(key:string)=>void;clearReport:(key:string)=>void}>()
const open=ref(false),pending=ref(false),invalid=ref<'email'|'password'|null>(null),email=ref(''),password=ref(''),redirecting=ref(false)
const trigger=ref<HTMLButtonElement|null>(null),emailInput=ref<HTMLInputElement|null>(null),input=ref<HTMLInputElement|null>(null)
const available=computed(()=>props.identity.provider==='email'&&props.identity.googleLink==='available')
const t=(key:string)=>emailAuthText(props.locale,key)
let generation=0
function reset(){generation++;open.value=false;pending.value=false;invalid.value=null;redirecting.value=false;email.value='';password.value=''}
watch(()=>[props.identity.email,props.identity.provider,props.identity.googleLink],reset)
onUnmounted(reset)
async function start(){if(!available.value||pending.value)return;open.value=true;email.value=props.identity.email??'';await nextTick();(props.identity.email?input.value:emailInput.value)?.focus()}
async function cancel(){if(pending.value)return;props.clearReport('Enter your password.');props.clearReport('Enter a valid email address.');reset();await nextTick();trigger.value?.focus()}
function edit(){if(invalid.value)props.clearReport(invalid.value==='email'?'Enter a valid email address.':'Enter your password.');invalid.value=null}
async function submit(){
  if(!available.value||!open.value||pending.value)return
  const account=props.identity.email??email.value.trim()
  if(!account||emailInput.value?.validity.typeMismatch){invalid.value='email';await nextTick();emailInput.value?.focus();props.report('Enter a valid email address.');return}
  if(!password.value){invalid.value='password';await nextTick();input.value?.focus();props.report('Enter your password.');return}
  const revision=++generation
  pending.value=true;invalid.value=null
  try{
    const result=await props.link(account,password.value)
    if(revision!==generation)return
    if(result==='redirecting'){redirecting.value=true;return}
    props.report(result==='invalid_credentials'?'Email or password is incorrect.':result==='rate_limited'?'Too many attempts. Please try again later.':'Request failed. Please try again.')
  }catch{if(revision===generation)props.report('Request failed. Please try again.')}
  finally{if(revision===generation){password.value='';pending.value=false}}
}
</script>
<template>
  <section class="card account-panel" aria-labelledby="account-title">
    <h2 id="account-title">{{ t('Your account') }}</h2>
    <div class="account-identity">
      <div v-if="identity.email" class="account-identity-label">
        <span class="subtle">{{ t('Verified email') }}</span>
        <strong id="verified-account-email">{{ identity.email }}</strong>
      </div>
      <span v-else class="subtle">{{ t('Signed in') }}</span>
      <span class="account-provider">{{ t(identity.provider==='google'?'Google account':'Email account') }}</span>
    </div>
    <p v-if="identity.googleLink==='linked'" class="subtle account-linked">{{ t('Google is linked') }}</p>
    <template v-if="available">
      <button v-if="!open" ref="trigger" type="button" class="ghost account-link-trigger" @click="start">{{ t('Link Google account') }}</button>
      <form v-else class="email-auth-form account-link-form" novalidate :aria-busy="pending" @submit.prevent="submit">
        <p class="subtle">{{ t(identity.email?'Confirm your password, then sign in to Google to link it to this account.':'Confirm your email and password, then sign in to Google to link it to this account.') }}</p>
        <div v-if="!identity.email" class="email-auth-field">
          <label for="account-link-email">{{ t('Email address') }}</label>
          <input id="account-link-email" ref="emailInput" v-model="email" type="email" autocomplete="email" autocapitalize="none" spellcheck="false" :disabled="pending||redirecting" required :aria-invalid="invalid==='email'" :aria-describedby="invalid==='email'?'account-link-error':undefined" @input="edit">
          <p v-if="invalid==='email'" id="account-link-error" class="field-error">{{ t('Enter a valid email address.') }}</p>
        </div>
        <div class="email-auth-field">
          <label for="account-link-password">{{ t('Password') }}</label>
          <input id="account-link-password" ref="input" v-model="password" type="password" autocomplete="current-password" :disabled="pending||redirecting" required :aria-invalid="invalid==='password'" :aria-describedby="invalid==='password'?'account-link-error':undefined" @input="edit">
          <p v-if="invalid==='password'" id="account-link-error" class="field-error">{{ t('Enter your password.') }}</p>
        </div>
        <div class="inline account-link-actions">
          <button type="submit" class="primary" :disabled="pending||redirecting">{{ t(redirecting?'Waiting for Google sign-in…':pending?'Please wait…':'Continue to Google') }}</button>
          <button type="button" class="ghost" :disabled="pending||redirecting" @click="cancel">{{ t('Cancel') }}</button>
        </div>
      </form>
    </template>
  </section>
</template>
