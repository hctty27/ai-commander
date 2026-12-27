<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { FULL_ACCOUNT, readVerification, type Verified } from './pairing-contract'
type OS = 'linux' | 'windows'
const props = defineProps<{
  locale:string; resetNonce:number; translate:(key:string)=>string
  commands:Readonly<Record<OS,string>>
  verify:(code:string)=>Promise<unknown>
  approve:(code:string,selectedClientId?:string)=>Promise<void>
  copy:(command:string)=>Promise<void>
  onError:(error:unknown)=>void
}>()
const os=ref<OS>('linux'), code=ref(''), verified=ref<Verified|null>(null)
const pending=ref(false), selectedClientId=ref<string|null>(null)
let generation=0
const full=computed(()=>verified.value?.requested_access===FULL_ACCOUNT?verified.value:null)
const locked=computed(()=>full.value?.selected_client_id!==null&&full.value?.selected_client_id!==undefined)
const visibleClients=computed(()=>full.value?(locked.value?full.value.eligible_clients.filter(c=>c.client_id===full.value?.selected_client_id):full.value.eligible_clients):[])
const canApprove=computed(()=>Boolean(verified.value&&!pending.value&&(!full.value||(selectedClientId.value!==null&&visibleClients.value.some(c=>c.client_id===selectedClientId.value)))))
watch(()=>props.resetNonce,()=>{generation++;code.value='';verified.value=null;selectedClientId.value=null;pending.value=false})
const text=(key:string)=>{void props.locale;return props.translate(key)}
const hint=computed(()=>text(os.value==='linux'?'v0.2.0 · Paste into a Linux terminal.':'v0.2.1 · Run in non-elevated x64 PowerShell. Admin-group accounts start at sign-in; standard local accounts use a boot task.'))
async function verify() {
  const revision=++generation
  pending.value=true
  try {
    const value=readVerification(await props.verify(code.value.trim().toUpperCase()))
    if(revision===generation){
      verified.value=value
      selectedClientId.value=value.requested_access===FULL_ACCOUNT?(value.selected_client_id??(value.eligible_clients.length===1?value.eligible_clients[0].client_id:null)):null
    }
  } catch(error) {
    if(revision===generation){verified.value=null;selectedClientId.value=null;props.onError(error)}
  } finally {if(revision===generation)pending.value=false}
}
function cancel(){generation++; verified.value=null;selectedClientId.value=null;pending.value=false}
async function approve(){
  if(!verified.value||!canApprove.value)return
  const value=verified.value.user_code, revision=++generation
  const client=full.value?selectedClientId.value??undefined:undefined
  verified.value=null;selectedClientId.value=null;pending.value=true
  try{await props.approve(value,client);if(revision===generation)code.value=''}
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
    <p class="notice">{{ text('Confirm access for your current OS account on the device, then select the MCP client during pairing. Action approvals remain separate. Background startup requires local system authorization.') }}</p>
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
      <div v-if="full" id="pair-full-scope" class="full-scope">
        <div class="scope-note">
          <strong>{{ text('Current OS account access') }}</strong>
          <p>{{ text('The device has authorized access within its current operating-system account. Choose which authorized MCP client may use this device.') }}</p>
        </div>
        <fieldset class="client-picker">
          <legend>{{ text('Authorized MCP client') }}</legend>
          <p v-if="!visibleClients.length" class="client-empty">
            {{ text(locked?'The previously selected client is no longer eligible. Verify again or reconnect that client.':'Connect and authorize an MCP client first, then verify again.') }}
          </p>
          <p v-if="locked" class="subtle">{{ text('Previously selected client (locked)') }}</p>
          <code v-if="locked&&!visibleClients.length" class="client-id">{{ full.selected_client_id }}</code>
          <div v-for="client in visibleClients" :key="client.client_id" class="client-choice" :class="{selected:selectedClientId===client.client_id}">
            <component :is="visibleClients.length>1&&!locked?'label':'div'" class="client-select">
              <input v-if="visibleClients.length>1&&!locked" type="radio" name="pair-client" :value="client.client_id" v-model="selectedClientId">
              <span class="client-meta"><strong>{{ client.client_name_unverified||text('Unnamed client') }}</strong><span class="subtle">{{ text('Unverified client name') }}</span></span>
              <span v-if="selectedClientId===client.client_id" class="client-selected">{{ text('Selected') }}</span>
            </component>
            <details class="client-details">
              <summary>{{ text('Client identity and callbacks') }}</summary>
              <span class="subtle">{{ text('Client ID') }}</span>
              <code class="client-id">{{ client.client_id }}</code>
              <span class="subtle">{{ text('Active callbacks') }}</span>
              <code v-for="uri in client.active_redirect_uris" :key="uri" class="client-id">{{ uri }}</code>
            </details>
          </div>
        </fieldset>
      </div>
      <div class="inline"><button type="button" id="pair-approve" class="primary" :disabled="!canApprove" @click="approve">{{ text('Authorize device') }}</button><button type="button" id="pair-cancel" class="ghost" @click="cancel">{{ text('Cancel') }}</button></div>
    </div>
  </div>
</template>
