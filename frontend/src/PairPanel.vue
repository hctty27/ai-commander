<script setup lang="ts">
import { computed, ref, watch } from 'vue'
type OS = 'linux' | 'windows'
type Verified = { device_name: string; user_code: string }
const props = defineProps<{
  locale:string; resetNonce:number; translate:(key:string)=>string
  commands:Readonly<Record<OS,string>>
  verify:(code:string)=>Promise<Verified>
  approve:(code:string)=>Promise<void>
  copy:(command:string)=>Promise<void>
  onError:(error:unknown)=>void
}>()
const os=ref<OS>('linux'), code=ref(''), verified=ref<Verified|null>(null)
const pending=ref(false)
let generation=0
watch(()=>props.resetNonce,()=>{generation++;code.value='';verified.value=null;pending.value=false})
const text=(key:string)=>{void props.locale;return props.translate(key)}
const hint=computed(()=>text(os.value==='linux'?'Paste into a Linux terminal.':'Paste into ordinary 64-bit Windows PowerShell.'))
async function verify() {
  const revision=++generation
  pending.value=true
  try {
    const value=await props.verify(code.value.trim().toUpperCase())
    if(revision===generation) verified.value=value
  } catch(error) {
    if(revision===generation){verified.value=null;props.onError(error)}
  } finally {if(revision===generation)pending.value=false}
}
function cancel(){generation++; verified.value=null;pending.value=false}
async function approve(){
  if(!verified.value)return
  const value=verified.value.user_code, revision=++generation
  verified.value=null;pending.value=true
  try{await props.approve(value);if(revision===generation)code.value=''}
  catch(error){if(revision===generation)props.onError(error)}
  finally{if(revision===generation)pending.value=false}
}
</script>
<template>
  <div class="step-block">
    <h3 class="pair-step">{{ text('1. Install the client') }}</h3>
    <p>{{ text('Run the command on the computer you want to connect, in an ordinary account without administrator or root privileges.') }}</p>
    <div class="install-tabs" role="group" :aria-label="text('Operating system')">
      <button type="button" id="install-linux" class="ghost" :aria-pressed="os==='linux'" @click="os='linux'">Linux x86_64</button>
      <button type="button" id="install-windows" class="ghost" :aria-pressed="os==='windows'" @click="os='windows'">Windows x64</button>
    </div>
    <p id="install-hint" class="subtle">{{ hint }}</p>
    <div class="command-box">
      <code id="install-command" tabindex="0" :aria-label="text('Installation command')">{{ commands[os] }}</code>
      <button type="button" id="copy-install" class="ghost install-copy" @click="copy(commands[os])">{{ text('Copy command') }}</button>
    </div>
    <p class="subtle">{{ text('The command downloads and directly executes the installer over HTTPS. The installer verifies the package checksum before installation; the command does not separately verify the downloaded script.') }}</p>
    <p class="notice">{{ text('Select the directories and permissions on this device. After pairing, confirm background startup locally.') }}</p>
  </div>
  <div class="step-block verify-block">
    <h3 class="pair-step">{{ text('2. Verify the device') }}</h3>
    <p>{{ text('Enter the code displayed on your computer and confirm the device.') }}</p>
    <form id="pair-form" @submit.prevent="verify">
      <label for="pair-code">{{ text('Verification code') }}</label>
      <div class="inline">
        <input id="pair-code" v-model="code" autocomplete="off" autocapitalize="characters" spellcheck="false" required :placeholder="text('Device code')">
        <button class="primary" type="submit" :disabled="pending">{{ text('Verify') }}</button>
      </div>
    </form>
    <div id="pair-confirm" class="confirm" :hidden="!verified">
      <strong>{{ text('Check this device') }}</strong><p id="pair-name">{{ verified ? verified.device_name + ' · ' + verified.user_code : '' }}</p>
      <div class="inline"><button type="button" id="pair-approve" class="primary" :disabled="pending" @click="approve">{{ text('Authorize device') }}</button><button type="button" id="pair-cancel" class="ghost" @click="cancel">{{ text('Cancel') }}</button></div>
    </div>
  </div>
</template>
