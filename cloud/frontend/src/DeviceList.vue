<script setup lang="ts">
import { nextTick, reactive, ref, shallowRef, watch } from 'vue'
import { AlertDialogRoot, AlertDialogPortal, AlertDialogOverlay, AlertDialogContent, AlertDialogTitle, AlertDialogDescription, AlertDialogCancel } from 'reka-ui'
import PlatformIcon from './PlatformIcon.vue'
type Device = { update?: { id: string; version: string }; id: string; device_name: string; device_alias?: string; original_device_name?: string; status: string; release_version?: string; manual_update_version?: string; platform?: string; last_connection_event_at_unix_seconds?:number|null }
type VersionInfo = { label: string; status?: string; href?: string; link?: string }
type Translate = (key: string, values?: Record<string, unknown>) => string
const props = defineProps<{
  devices: Device[]
  locale: string
  translate: Translate
  version: (device: Device) => VersionInfo
  perform: (kind: 'disconnect' | 'revoke' | 'update', device: Device) => Promise<void>
  rename: (device: Device, alias: string | null) => Promise<string | null>
}>()
const pending = reactive(new Set<string>())
const key = (kind: string, id: string) => JSON.stringify([kind, id])
function label(text: string, values?: Record<string, unknown>) {
  // Explicit reactive locale dependency for translations held by the core.
  void props.locale
  return props.translate(text, values)
}
function offer(device: Device) {
  const target = device.update
  if (device.status !== 'online' || !target || typeof target.id !== 'string' ||
      !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(target.id) ||
      typeof target.version !== 'string' || !/^v\d{1,10}\.\d{1,10}\.\d{1,10}$/.test(target.version)) return
  return target
}
function current(item: Selection) {
  const device = props.devices.find(row => row.id === item.device.id)
  if (!device) return false
  if (item.kind !== 'update') return true
  const next = offer(device)
  return !!next && next.id === item.device.update?.id && next.version === item.device.update.version
}
function lastConnection(device:Device) {
  const value=device.last_connection_event_at_unix_seconds
  if(typeof value!=='number'||!Number.isSafeInteger(value)||value<0||value>8640000000000)return label('Last connection event unknown')
  return label('Last connection event: {time}',{time:new Intl.DateTimeFormat(props.locale,{dateStyle:'medium',timeStyle:'short'}).format(new Date(value*1000))})
}
function release(device: Device) {
  void props.locale
  return props.version(device)
}
type Selection = { kind: 'disconnect' | 'revoke' | 'update' | 'rename'; device: Device }
const selection = shallowRef<Selection|null>(null)
const busy = ref(false)
const aliasInput = ref('')
const aliasError = ref('')
const aliasValid = () => [...aliasInput.value.trim()].length <= 64
let returnTrigger: HTMLElement|null = null
function ask(kind: Selection['kind'], device: Device, event: MouseEvent) {
  if (selection.value || busy.value || pending.has(key(kind,device.id))) return
  returnTrigger = event.currentTarget as HTMLButtonElement
  // Snapshot exactly the device the owner clicked. Never infer an alias from its name.
  if (kind === 'rename') { aliasInput.value = device.device_alias ?? device.device_name; aliasError.value = '' }
  selection.value = {kind, device: {...device}}
}
function closeSelection() {
  if(!selection.value)return
  const trigger=returnTrigger
  returnTrigger=null
  selection.value=null
  // Restore after the modal focus scope has finished unmounting. A successful
  // disconnect/revoke may remove the original button, so use the visible refresh.
  void nextTick(()=>setTimeout(()=>{
    if(selection.value)return
    if(trigger?.isConnected&&!trigger.hasAttribute('disabled')&&trigger.getClientRects().length)trigger.focus()
    else {
      const fallback=document.getElementById('reload')
      if(fallback?.getClientRects().length)fallback.focus()
    }
  },0))
}
function focusRename(event: Event) {
  if (selection.value?.kind !== 'rename') return
  event.preventDefault()
  void nextTick(() => {
    const input = document.getElementById('device-alias-input') as HTMLInputElement | null
    input?.focus(); input?.select()
  })
}
function dialogOpen(open: boolean) {
  if (!open && !busy.value) closeSelection()
}
async function execute() {
  const item=selection.value
  if(!item || busy.value)return
  if(!current(item))return closeSelection()
  const k=key(item.kind,item.device.id)
  if(pending.has(k))return
  busy.value=true
  pending.add(k)
  let close = true
  try {
    if (item.kind === 'rename') {
      if (!aliasValid()) { close = false; return }
      const alias = aliasInput.value.trim() || null
      const error = await props.rename(item.device, alias)
      close = error === null
      aliasError.value = error ?? ''
    } else await props.perform(item.kind,item.device)
  }
  finally {
    pending.delete(k)
    busy.value=false
    if(selection.value===item && (close || !current(item)))closeSelection()
  }
}
// If a refresh removes the selected device (including sign-out), close without
// sending a new action. An already confirmed request retains its existing semantics.
watch(()=>props.devices,()=>{
  const item=selection.value
  if(item&&!busy.value&&!current(item))closeSelection()
})
</script>
<template>
  <div v-if="!devices.length" class="empty">
    <svg aria-hidden="true" viewBox="0 0 88 68" fill="none">
      <circle fill="var(--tint)" cx="44" cy="34" r="33"/>
      <g stroke="currentColor" stroke-width="2.3" stroke-linejoin="round" stroke-linecap="round">
        <rect x="16" y="13" width="49" height="34" rx="4" fill="var(--paper)"/>
        <path d="M30 54h21m-11-7v7M25 23l6 5-6 5m11 0h7"/>
        <circle cx="63" cy="43" r="13" fill="var(--paper)"/><path d="M63 37v12m-6-6h12"/>
      </g>
    </svg>
    <p>{{ label('No devices yet. Pair a device to get started.') }}</p>
  </div>
  <template v-else>
    <div v-for="device in devices" :key="device.id" class="row device-card">
      <div class="row-info">
        <PlatformIcon :platform="device.platform" class="computer"/>
        <div>
          <div class="row-name-line"><span class="row-name">{{ device.device_name }}</span></div>
          <div class="row-version"><span class="device-platform-name">{{ device.platform==='windows'?'Windows':device.platform==='linux'?'Linux':label('OS not reported') }} · </span><span class="version-label">{{ release(device).label }}</span></div>
          <div v-if="device.status !== 'online'" class="subtle">{{ lastConnection(device) }}</div>
          <span v-if="offer(device)" class="version-status">{{ label('Update to {version}', {version:device.update?.version}) }}</span>
          <span v-if="release(device).status" class="version-status">{{ release(device).status }}</span>
        </div>
      </div>
      <span class="badge" :class="{ online: device.status === 'online' }">{{ label(device.status === 'online' ? 'Online' : 'Offline') }}</span>
      <details class="compact-menu device-menu">
        <summary :aria-label="label('Device details for {name}',{name:device.device_name})" :title="label('Device details')">⋯</summary>
        <div class="compact-menu-content">
          <div class="row-original">{{ label('Original name: {name}', {name:device.original_device_name || device.device_name}) }}</div>
          <div class="row-id">{{ device.id }}</div>
          <a v-if="release(device).href" class="version-update" :href="release(device).href" target="_blank" rel="noreferrer">{{ release(device).link }}</a>
          <div class="device-menu-actions">
            <button type="button" class="quiet device-rename" :aria-label="label('Rename {name}',{name:device.device_name})" :disabled="pending.has(key('rename',device.id))" @click="ask('rename',device,$event)">{{ label('Rename device') }}</button>
            <button v-if="offer(device)" type="button" class="quiet device-update" :disabled="pending.has(key('update',device.id))" @click="ask('update',device,$event)">{{ label('Update to {version}',{version:device.update?.version}) }}</button>
            <button v-if="device.status === 'online'" type="button" class="quiet" :disabled="pending.has(key('disconnect',device.id))" @click="ask('disconnect',device,$event)">{{ label('Disconnect') }}</button>
            <button type="button" class="quiet danger" :disabled="pending.has(key('revoke',device.id))" @click="ask('revoke',device,$event)">{{ label('Revoke') }}</button>
          </div>
        </div>
      </details>
    </div>
  </template>
  <AlertDialogRoot :open="selection!==null" @update:open="dialogOpen">
    <AlertDialogPortal>
      <AlertDialogOverlay class="device-dialog-overlay"/>
      <AlertDialogContent v-if="selection" class="device-dialog" @open-auto-focus="focusRename" @close-auto-focus="$event.preventDefault()" @escape-key-down="busy && $event.preventDefault()">
        <div class="device-dialog-mark" :class="{ destructive: selection.kind==='revoke' }" aria-hidden="true">
          <svg viewBox="0 0 24 24" class="icon">
            <path v-if="selection.kind==='revoke'" d="M4 6h16M9 6V3h6v3M6 6l1 13a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2l1-13m-8 4v7m4-7v7"/>
            <path v-else-if="selection.kind==='rename'" d="m14 5 5 5M4 20l5-1 12-12-5-5L4 14z"/>
            <path v-else-if="selection.kind==='update'" d="M12 3v12m-5-5 5 5 5-5M4 16v4h16v-4"/>
            <path v-else d="M12 2v10m-5-7a9 9 0 1 0 10 0"/>
          </svg>
        </div>
        <AlertDialogTitle>{{ label(selection.kind==='rename'?'Rename device':selection.kind==='update'?'Update device':selection.kind==='revoke'?'Revoke device access':'Disconnect device') }}</AlertDialogTitle>
        <AlertDialogDescription>{{ label(selection.kind==='rename'?'Only the display name changes. The original device name and permissions stay the same.':selection.kind==='update'?'Update {name} to {version}? Remote access will pause while the device restarts.':selection.kind==='revoke'?'Revoke access for {name}? A new pairing will be required.':'Stop remote access to {name}?',{name:selection.device.device_name,version:selection.device.update?.version}) }}</AlertDialogDescription>
        <div v-if="selection.kind==='rename'" class="device-alias-field">
          <label for="device-alias-input">{{ label('Device name') }}</label>
          <input id="device-alias-input" v-model="aliasInput" @input="aliasError=''" :placeholder="selection.device.original_device_name || selection.device.device_name" autocomplete="off" :disabled="busy" @keydown.enter.prevent="execute"/>
          <div class="device-alias-meta">
            <span>{{ label('Original name: {name}', {name:selection.device.original_device_name || selection.device.device_name}) }}</span>
            <button type="button" class="quiet" :disabled="busy" @click="aliasInput=''; aliasError=''">{{ label('Restore original name') }}</button>
          </div>
          <p v-if="!aliasValid()" class="device-alias-error" role="alert">{{ label('Use at most 64 characters.') }}</p>
          <p v-else-if="aliasError" class="device-alias-error" role="alert">{{ label(aliasError) }}</p>
        </div>
        <div class="device-dialog-actions">
          <AlertDialogCancel id="device-action-cancel" class="ghost" type="button" :disabled="busy">{{ label('Cancel') }}</AlertDialogCancel>
          <button id="device-action-confirm" type="button" :class="selection.kind==='revoke'?'destructive-action':'primary'" :disabled="busy || (selection.kind==='rename' && !aliasValid())" @click="execute">
            {{ label(selection.kind==='rename'?'Save':selection.kind==='update'?'Update':selection.kind==='revoke'?'Revoke':'Disconnect') }}
          </button>
        </div>
      </AlertDialogContent>
    </AlertDialogPortal>
  </AlertDialogRoot>
</template>
