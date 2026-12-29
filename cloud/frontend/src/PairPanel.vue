<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import { FULL_ROOT, readVerification, type FullAccess, type Verified } from './pairing-contract'
import { useCopyFeedback } from './copy-feedback'
import PlatformIcon from './PlatformIcon.vue'
import { DialogRoot, DialogPortal, DialogOverlay, DialogContent, DialogTitle, DialogDescription, DialogClose, DialogTrigger } from 'reka-ui'
type OS = 'linux' | 'windows'
const props = defineProps<{
  locale:string; resetNonce:number; translate:(key:string)=>string
  commands:Readonly<Record<OS,string>>
  verify:(code:string)=>Promise<unknown>
  approve:(code:string,access?:FullAccess)=>Promise<void>
  copy:(command:string)=>Promise<boolean>
  onError:(error:unknown)=>string
  onValidationError:(key:string|null)=>void
}>()
const os=ref<OS>('linux'), code=ref(''), verified=ref<Verified|null>(null)
const {copied,copyValue,resetCopy}=useCopyFeedback(value=>props.copy(value))
watch(os,resetCopy)
watch(()=>props.commands[os.value],resetCopy)
const open=ref(false), pending=ref(false), codeError=ref(''), requestError=ref('')
const confirmation=ref<HTMLElement|null>(null)
const codeInput=ref<HTMLInputElement|null>(null)
let generation=0
const full=computed(()=>verified.value?.requested_access?verified.value:null)
const canApprove=computed(()=>Boolean(verified.value&&!pending.value))
watch(()=>props.resetNonce,()=>{resetCopy();generation++;code.value='';codeError.value='';requestError.value='';verified.value=null;pending.value=false;open.value=false})
const text=(key:string)=>{void props.locale;return props.translate(key)}
function editingCode(){
  if(codeError.value)props.onValidationError(null)
  codeError.value='';requestError.value=''
  if(verified.value)cancel()
}
async function verify() {
  if(pending.value)return
  requestError.value=''
  const normalized=code.value.trim().toUpperCase()
  codeError.value=!normalized?'Enter the verification code.':!(/^[0-9A-F]{12}$/.test(normalized))?'Use the 12-character code (0–9, A–F).':''
  if(codeError.value){
    await nextTick()
    codeInput.value?.focus()
    props.onValidationError(codeError.value)
    return
  }
  const revision=++generation
  pending.value=true
  try {
    const value=readVerification(await props.verify(normalized))
    if(value.user_code!==normalized)throw new Error('Mismatched pair verification')
    if(revision===generation)verified.value=value
  } catch(error) {
    if(revision===generation){verified.value=null;requestError.value=props.onError(error)}
  } finally {if(revision===generation)pending.value=false}
  await nextTick()
  if(revision!==generation)return
  if(verified.value){
    confirmation.value?.focus({preventScroll:true})
    confirmation.value?.scrollIntoView({block:'nearest'})
  }else codeInput.value?.focus()
}
function cancel(){generation++; verified.value=null;pending.value=false;requestError.value=''}
function changed(value:boolean){
  if(!value&&pending.value)return
  if(!value){cancel();codeError.value='';code.value='';props.onValidationError(null)}
  open.value=value
}
async function approve(){
  if(!verified.value||!canApprove.value)return
  const value=verified.value.user_code, revision=++generation
  const access=verified.value.requested_access
  verified.value=null;pending.value=true;requestError.value=''
  try{await props.approve(value,access);if(revision===generation){code.value='';open.value=false}}
  catch(error){if(revision===generation)requestError.value=props.onError(error)}
  finally{if(revision===generation)pending.value=false}
}
</script>
<template>
  <div class="step-block">
    <h3 class="pair-step"><span>1</span>{{ text('Install the client') }}</h3>
    <div class="terminal">
      <div class="terminal-bar">
        <div class="install-tabs" role="group" :aria-label="text('Operating system')">
          <button type="button" id="install-linux" :aria-pressed="os==='linux'" @click="os='linux'">
            <PlatformIcon platform="linux" decorative/>
            Linux x86_64
          </button>
          <button type="button" id="install-windows" :aria-pressed="os==='windows'" @click="os='windows'">
            <PlatformIcon platform="windows" decorative/>
            Windows x64
          </button>
        </div>
        <button type="button" id="copy-install" @click="copyValue(commands[os])">
          <svg aria-hidden="true" class="icon" viewBox="0 0 24 24"><rect x="8" y="8" width="13" height="13" rx="2.5"/><path d="M15 5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2"/></svg>
          <span aria-live="polite">{{ text(copied?'Copied':'Copy command') }}</span>
        </button>
      </div>
      <div class="command-box">
        <span aria-hidden="true">{{ os==='linux' ? '$' : 'PS>' }}</span>
        <code id="install-command" tabindex="0" :aria-label="text('Installation command')">{{ commands[os] }}</code>
      </div>
    </div>
  </div>
  <div class="step-block verify-block">
    <h3 class="pair-step"><span>2</span>{{ text('Verify the device') }}</h3>
    <DialogRoot :open="open" @update:open="changed">
      <DialogTrigger id="pair-open" type="button" class="primary">{{ text('Verify the device') }}</DialogTrigger>
      <DialogPortal>
        <DialogOverlay class="device-dialog-overlay"/>
        <DialogContent class="device-dialog pair-dialog" @escape-key-down="pending && $event.preventDefault()" @pointer-down-outside="pending && $event.preventDefault()" @interact-outside="pending && $event.preventDefault()">
          <DialogTitle>{{ text('Verify the device') }}</DialogTitle>
          <DialogDescription>{{ text('Enter the code shown on your device.') }}</DialogDescription>
          <form id="pair-form" novalidate @submit.prevent="verify">
            <label for="pair-code">{{ text('Verification code') }}</label>
            <div class="inline">
              <input id="pair-code" ref="codeInput" v-model="code" @input="editingCode" :aria-invalid="Boolean(codeError)" :aria-describedby="codeError?'pair-code-error':undefined" :disabled="pending" :aria-label="text('Verification code')" autocomplete="off" autocapitalize="characters" spellcheck="false" required :placeholder="text('Device code')">
              <button class="primary" type="submit" :disabled="pending">{{ text('Verify') }}</button>
            </div>
            <p v-if="codeError" id="pair-code-error" class="field-error" role="alert">{{ text(codeError) }}</p>
          </form>
          <p v-if="pending" role="status" class="pair-local-status">{{ text('Please wait…') }}</p>
          <p v-if="requestError" role="alert" class="pair-local-error">{{ requestError }}</p>
          <div id="pair-confirm" ref="confirmation" class="confirm" :hidden="!verified" tabindex="-1" role="group" aria-labelledby="check-title pair-name">
            <strong id="check-title">{{ text('Check this device') }}</strong><p id="pair-name">{{ verified ? verified.device_name + ' · ' + verified.user_code : '' }}</p>
            <div v-if="full" id="pair-full-scope" class="full-scope">
              <div class="scope-note">
                <strong>{{ text(full.requested_access===FULL_ROOT?'Machine-wide Linux root access':'Current OS account access') }}</strong>
                <p>{{ text(full.requested_access===FULL_ROOT?'This device has locally authorized machine-wide root access. Authorized MCP clients on your account may use it.':'The device has authorized access within its current operating-system account. Authorized MCP clients on your account may use this device.') }}</p>
              </div>
            </div>
            <div class="device-dialog-actions"><button type="button" id="pair-approve" class="primary" :disabled="!canApprove" @click="approve">{{ text('Authorize device') }}</button><button type="button" id="pair-cancel" class="ghost" @click="cancel(); codeInput?.focus()">{{ text('Cancel') }}</button></div>
          </div>
          <div v-if="!verified" class="device-dialog-actions">
            <DialogClose type="button" class="ghost" :disabled="pending">{{ text('Cancel') }}</DialogClose>
          </div>
        </DialogContent>
      </DialogPortal>
    </DialogRoot>
  </div>
</template>
