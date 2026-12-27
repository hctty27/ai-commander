<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, watch } from 'vue'
import type { VerifiedAccountIdentity, GoogleLinkSubmit } from './email-auth-contract'
import { emailAuthText } from './email-auth-copy'
import './email-auth.css'
const props=defineProps<{locale:string;identity:VerifiedAccountIdentity;link:GoogleLinkSubmit;report:(key:string)=>void;clearReport:(key:string)=>void}>()
const open=ref(false),pending=ref(false),invalid=ref(false),password=ref(''),redirecting=ref(false)
const trigger=ref<HTMLButtonElement|null>(null),input=ref<HTMLInputElement|null>(null)
const available=computed(()=>props.identity.provider==='email'&&props.identity.googleLink==='available')
const t=(key:string)=>emailAuthText(props.locale,key)
let generation=0
function reset(){generation++;open.value=false;pending.value=false;invalid.value=false;redirecting.value=false;password.value=''}
watch(()=>[props.identity.email,props.identity.provider,props.identity.googleLink],reset)
onUnmounted(reset)
async function start(){if(!available.value||pending.value)return;open.value=true;await nextTick();input.value?.focus()}
async function cancel(){if(pending.value)return;props.clearReport('Enter your password.');reset();await nextTick();trigger.value?.focus()}
function edit(){if(invalid.value)props.clearReport('Enter your password.');invalid.value=false}
async function submit(){
  if(!available.value||!open.value||pending.value)return
  if(!password.value){invalid.value=true;await nextTick();input.value?.focus();props.report('Enter your password.');return}
  const revision=++generation,account=props.identity.email
  pending.value=true;invalid.value=false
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
      <div class="account-identity-label">
        <span class="subtle">{{ t('Verified email') }}</span>
        <strong id="verified-account-email">{{ identity.email }}</strong>
      </div>
      <span class="account-provider">{{ t(identity.provider==='google'?'Google account':'Email account') }}</span>
    </div>
    <p v-if="identity.googleLink==='linked'" class="subtle account-linked">{{ t('Google is linked') }}</p>
    <template v-if="available">
      <button v-if="!open" ref="trigger" type="button" class="ghost account-link-trigger" @click="start">{{ t('Link Google account') }}</button>
      <form v-else class="email-auth-form account-link-form" novalidate :aria-busy="pending" @submit.prevent="submit">
        <p class="subtle">{{ t('Confirm your password, then sign in to Google to link it to this account.') }}</p>
        <div class="email-auth-field">
          <label for="account-link-password">{{ t('Password') }}</label>
          <input id="account-link-password" ref="input" v-model="password" type="password" autocomplete="current-password" :disabled="pending||redirecting" required :aria-invalid="invalid" :aria-describedby="invalid?'account-link-error':undefined" @input="edit">
          <p v-if="invalid" id="account-link-error" class="field-error">{{ t('Enter your password.') }}</p>
        </div>
        <div class="inline account-link-actions">
          <button type="submit" class="primary" :disabled="pending||redirecting">{{ t(redirecting?'Waiting for Google sign-in…':pending?'Please wait…':'Continue to Google') }}</button>
          <button type="button" class="ghost" :disabled="pending||redirecting" @click="cancel">{{ t('Cancel') }}</button>
        </div>
      </form>
    </template>
  </section>
</template>
