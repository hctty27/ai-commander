<script setup lang="ts">
import { nextTick, ref, shallowRef, watch } from 'vue'
import { AlertDialogRoot, AlertDialogPortal, AlertDialogOverlay, AlertDialogContent, AlertDialogTitle, AlertDialogDescription, AlertDialogCancel } from 'reka-ui'
import type { AuthorizedClient, GrantFamily } from './authorized-clients-contract'
import './authorized-clients.css'
type Translate=(key:string,values?:Record<string,unknown>)=>string
const props=defineProps<{rows:AuthorizedClient[];locale:string;status:'loading'|'ready'|'error';epoch:number;translate:Translate;refresh:()=>void;revoke:(client:AuthorizedClient)=>Promise<void>;extend:(client:AuthorizedClient,family:GrantFamily,days:number)=>Promise<boolean>}>()
const selection=shallowRef<AuthorizedClient|null>(null),busy=ref(false)
const family=shallowRef<GrantFamily|null>(null),days=ref(7),extendError=ref(false)
let trigger:HTMLElement|null=null,generation=0
const date=(seconds:number)=>new Intl.DateTimeFormat(props.locale,{dateStyle:'medium',timeStyle:'short'}).format(new Date(seconds*1000))
const remaining=(seconds:number)=>Math.max(0,Math.ceil((seconds-Date.now()/1000)/86400))
const proposed=()=>family.value?Math.min(family.value.expires_at+days.value*86400,Math.floor(Date.now()/1000)+90*86400):0
function askExtend(row:AuthorizedClient,f:GrantFamily,event:MouseEvent){
  if(selection.value||busy.value||props.status!=='ready')return
  ask(row,event);if(selection.value?.client_id===row.client_id){family.value={...f};days.value=7;extendError.value=false}
}
function label(key:string,values?:Record<string,unknown>){void props.locale;return props.translate(key,values)}
function name(row:AuthorizedClient){return row.client_name_unverified||label('Unnamed client')}
function time(row:AuthorizedClient){
  if(row.authorized_at===null)return null
  return new Intl.DateTimeFormat(props.locale,{dateStyle:'medium',timeStyle:'short'}).format(new Date(row.authorized_at*1000))
}
function ask(row:AuthorizedClient,event:MouseEvent){
  if(selection.value||busy.value||props.status!=='ready')return
  trigger=event.currentTarget as HTMLButtonElement
  family.value=null;extendError.value=false;selection.value={...row,active_redirect_uris:[...row.active_redirect_uris]}
}
function close(){
  if(!selection.value)return
  const returnTo=trigger;trigger=null;selection.value=null;family.value=null
  void nextTick(()=>setTimeout(()=>{
    if(selection.value)return
    if(returnTo?.isConnected&&!returnTo.hasAttribute('disabled')&&returnTo.getClientRects().length)returnTo.focus()
    else{const fallback=document.getElementById('reload');if(fallback?.getClientRects().length)fallback.focus()}
  },0))
}
function openChanged(open:boolean){if(!open&&!busy.value)close()}
async function confirm(){
  const row=selection.value
  if(!row||busy.value)return
  const revision=++generation
  busy.value=true
  let completed=false
  try{if(family.value){completed=await props.extend(row,family.value,days.value);if(!completed)extendError.value=true}else{await props.revoke(row);completed=true}}
  finally{if(revision===generation){busy.value=false;if(completed&&selection.value===row)close()}}
}
watch(()=>props.epoch,()=>{generation++;selection.value=null;family.value=null;trigger=null;busy.value=false})
watch(()=>props.rows,rows=>{if(selection.value&&!rows.some(row=>row.client_id===selection.value?.client_id))close()})
</script>
<template>
  <div class="clients-panel" :aria-busy="status==='loading'">
    <div v-if="status==='loading'" class="client-state" role="status"><span class="loading-ring" aria-hidden="true"></span>{{ label('Loading authorized clients…') }}</div>
    <div v-else-if="status==='error'" class="client-state" role="status">
      <span>{{ label('Could not load authorized clients') }}</span>
      <button type="button" class="ghost" @click="refresh">{{ label('Try again') }}</button>
    </div>
    <div v-else-if="!rows.length" class="client-state">{{ label('No authorized clients yet.') }}</div>
    <template v-else>
      <div v-for="row in rows" :key="row.client_id" class="client-row">
        <svg class="client-mark icon" aria-hidden="true" viewBox="0 0 24 24"><rect x="3" y="5" width="18" height="14" rx="4"/><path d="m8 12 2.5 2.5L16 9"/></svg>
        <div class="client-row-main">
          <div class="client-name">{{ name(row) }}</div>
          <span class="subtle client-expiry" v-if="row.expires_at!==null">{{ label(row.grant_families.length>1?'Latest expiry: {time}':'Expires {time}',{time:date(row.expires_at)}) }} · {{ label('{days} days remaining',{days:remaining(row.expires_at)}) }}</span>
          <span class="subtle" v-else>{{ label('Authorization expiry unknown') }}</span>
          <div v-if="time(row)!==null" class="subtle client-authorized-time">{{ label('Authorized at {time}',{time:time(row)}) }}</div>
        </div>
        <span class="badge online">{{ label('Authorized') }}</span>
        <details class="client-row-details compact-menu">
          <summary :aria-label="label('Client details for {name}',{name:name(row)})" :title="label('Client details')">⋯</summary>
          <div class="compact-menu-content">
            <span class="subtle">{{ label('Unverified client name') }}</span>
            <span class="subtle">{{ label('Client ID') }}</span>
            <code class="client-id">{{ row.client_id }}</code>
            <span class="subtle">{{ label('Active callbacks') }}</span>
            <code v-for="uri in row.active_redirect_uris" :key="uri" class="client-id">{{ uri }}</code>
            <div v-for="grant in row.grant_families" :key="grant.id" class="client-grant">
              <code class="client-id">{{ grant.redirect_uri }}</code>
              <span class="subtle">{{ label('Expires {time}',{time:date(grant.expires_at)}) }}</span>
              <button type="button" class="quiet client-extend" :disabled="busy||remaining(grant.expires_at)===0" @click="askExtend(row,grant,$event)">{{ label('Extend authorization') }}</button>
            </div>
            <button type="button" class="quiet danger client-revoke" :disabled="busy" @click="ask(row,$event)">{{ label('Revoke') }}</button>
          </div>
        </details>
      </div>
    </template>
    <AlertDialogRoot :open="selection!==null" @update:open="openChanged">
      <AlertDialogPortal>
        <AlertDialogOverlay class="device-dialog-overlay"/>
        <AlertDialogContent v-if="selection" class="device-dialog" @close-auto-focus="$event.preventDefault()" @escape-key-down="busy && $event.preventDefault()">
          <div class="device-dialog-mark" :class="{destructive:!family}" aria-hidden="true"><svg viewBox="0 0 24 24" class="icon"><path v-if="family" d="M12 7v5l3 2M21 12a9 9 0 1 1-9-9 9 9 0 0 1 9 9Z"/><path v-else d="M4 6h16M9 6V3h6v3M6 6l1 13a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2l1-13m-8 4v7m4-7v7"/></svg></div>
          <AlertDialogTitle>{{ label(family?'Extend authorization':'Revoke client authorization') }}</AlertDialogTitle>
          <AlertDialogDescription>{{ family?label('Keep the same authorization for {name}. Maximum validity is 90 days from today.',{name:name(selection)}):label('Revoke {name} for this account? The client must be authorized again. Devices remain paired.',{name:name(selection)}) }}</AlertDialogDescription>
          <div v-if="family" class="client-extension">
            <label for="client-extension-days">{{ label('Extend by') }}</label>
            <select id="client-extension-days" v-model.number="days" :disabled="busy">
              <option v-for="period in [7,30,90]" :value="period" :key="period">{{ label('{days} days',{days:period}) }}</option>
            </select>
            <p>{{ label('Expires {time}',{time:date(family.expires_at)}) }}</p>
            <p>{{ label('New expiration: {time}',{time:date(proposed())}) }}</p>
            <p v-if="extendError" role="alert">{{ label('Authorization changed. Refresh and try again.') }}</p>
          </div>
          <div class="device-dialog-actions">
            <AlertDialogCancel id="client-action-cancel" class="ghost" type="button" :disabled="busy">{{ label('Cancel') }}</AlertDialogCancel>
            <button id="client-action-confirm" type="button" :class="family?'primary':'destructive-action'" :disabled="busy || (family!==null&&proposed()<=family.expires_at)" @click="confirm">{{ label(family?'Extend authorization':'Revoke') }}</button>
          </div>
        </AlertDialogContent>
      </AlertDialogPortal>
    </AlertDialogRoot>
  </div>
</template>
