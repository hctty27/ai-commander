<script setup lang="ts">
import { nextTick, ref, shallowRef, watch } from 'vue'
import { AlertDialogRoot, AlertDialogPortal, AlertDialogOverlay, AlertDialogContent, AlertDialogTitle, AlertDialogDescription, AlertDialogCancel } from 'reka-ui'
import type { AuthorizedClient } from './authorized-clients-contract'
import './authorized-clients.css'
type Translate=(key:string,values?:Record<string,unknown>)=>string
const props=defineProps<{rows:AuthorizedClient[];locale:string;status:'loading'|'ready'|'error';epoch:number;translate:Translate;refresh:()=>void;revoke:(client:AuthorizedClient)=>Promise<void>}>()
const selection=shallowRef<AuthorizedClient|null>(null),busy=ref(false)
let trigger:HTMLButtonElement|null=null,generation=0
function label(key:string,values?:Record<string,unknown>){void props.locale;return props.translate(key,values)}
function name(row:AuthorizedClient){return row.client_name_unverified||label('Unnamed client')}
function time(row:AuthorizedClient){
  if(row.authorized_at===null)return null
  return new Intl.DateTimeFormat(props.locale,{dateStyle:'medium',timeStyle:'short'}).format(new Date(row.authorized_at*1000))
}
function ask(row:AuthorizedClient,event:MouseEvent){
  if(selection.value||busy.value||props.status!=='ready')return
  trigger=event.currentTarget as HTMLButtonElement
  selection.value={...row,active_redirect_uris:[...row.active_redirect_uris]}
}
function close(){
  if(!selection.value)return
  const returnTo=trigger;trigger=null;selection.value=null
  void nextTick(()=>setTimeout(()=>{
    if(selection.value)return
    if(returnTo?.isConnected&&!returnTo.disabled&&returnTo.getClientRects().length)returnTo.focus()
    else{const fallback=document.getElementById('reload');if(fallback?.getClientRects().length)fallback.focus()}
  },0))
}
function openChanged(open:boolean){if(!open&&!busy.value)close()}
async function confirm(){
  const row=selection.value
  if(!row||busy.value)return
  const revision=++generation
  busy.value=true
  try{await props.revoke(row)}
  finally{if(revision===generation){busy.value=false;if(selection.value===row)close()}}
}
watch(()=>props.epoch,()=>{generation++;selection.value=null;trigger=null;busy.value=false})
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
          <span class="subtle">{{ label('Unverified client name') }}</span>
          <div v-if="time(row)!==null" class="subtle client-authorized-time">{{ label('Authorized at {time}',{time:time(row)}) }}</div>
          <details class="client-row-details">
            <summary>{{ label('Client details') }}</summary>
            <span class="subtle">{{ label('Client ID') }}</span>
            <code class="client-id">{{ row.client_id }}</code>
            <span class="subtle">{{ label('Active callbacks') }}</span>
            <code v-for="uri in row.active_redirect_uris" :key="uri" class="client-id">{{ uri }}</code>
          </details>
        </div>
        <span class="badge online">{{ label('Authorized') }}</span>
        <button type="button" class="quiet danger client-revoke" :disabled="busy" @click="ask(row,$event)">
          <svg class="icon" aria-hidden="true" viewBox="0 0 24 24"><path d="M4 6h16M9 6V3h6v3M6 6l1 13a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2l1-13m-8 4v7m4-7v7"/></svg>{{ label('Revoke') }}
        </button>
      </div>
    </template>
    <AlertDialogRoot :open="selection!==null" @update:open="openChanged">
      <AlertDialogPortal>
        <AlertDialogOverlay class="device-dialog-overlay"/>
        <AlertDialogContent v-if="selection" class="device-dialog" @close-auto-focus="$event.preventDefault()" @escape-key-down="busy && $event.preventDefault()">
          <div class="device-dialog-mark destructive" aria-hidden="true"><svg viewBox="0 0 24 24" class="icon"><path d="M4 6h16M9 6V3h6v3M6 6l1 13a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2l1-13m-8 4v7m4-7v7"/></svg></div>
          <AlertDialogTitle>{{ label('Revoke client authorization') }}</AlertDialogTitle>
          <AlertDialogDescription>{{ label('Revoke {name} for this account? The client must be authorized again. Devices remain paired.',{name:name(selection)}) }}</AlertDialogDescription>
          <div class="device-dialog-actions">
            <AlertDialogCancel id="client-action-cancel" class="ghost" type="button" :disabled="busy">{{ label('Cancel') }}</AlertDialogCancel>
            <button id="client-action-confirm" type="button" class="destructive-action" :disabled="busy" @click="confirm">{{ label('Revoke') }}</button>
          </div>
        </AlertDialogContent>
      </AlertDialogPortal>
    </AlertDialogRoot>
  </div>
</template>
