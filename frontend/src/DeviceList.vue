<script setup lang="ts">
import { reactive } from 'vue'
type Device = { id: string; device_name: string; status: string; release_version?: string }
type VersionInfo = { label: string; status?: string; href?: string; link?: string }
type Translate = (key: string, values?: Record<string, unknown>) => string
const props = defineProps<{
  devices: Device[]
  locale: string
  translate: Translate
  version: (device: Device) => VersionInfo
  perform: (kind: 'disconnect' | 'revoke', device: Device) => Promise<void>
}>()
const pending = reactive(new Set<string>())
const key = (kind: string, id: string) => JSON.stringify([kind, id])
function label(text: string, values?: Record<string, unknown>) {
  // Explicit reactive locale dependency for translations held by the core.
  void props.locale
  return props.translate(text, values)
}
function release(device: Device) {
  void props.locale
  return props.version(device)
}
async function perform(kind: 'disconnect' | 'revoke', device: Device) {
  const k = key(kind, device.id)
  if (pending.has(k)) return
  pending.add(k)
  try { await props.perform(kind, device) } finally { pending.delete(k) }
}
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
    <div class="columns row-head" aria-hidden="true">
      <span>{{ label('Device') }}</span><span>{{ label('Status') }}</span>
      <span>{{ label('Client version') }}</span><span>{{ label('Actions') }}</span>
    </div>
    <div v-for="device in devices" :key="device.id" class="row columns">
      <div class="row-info">
        <svg class="icon computer" viewBox="0 0 24 24" aria-hidden="true"><rect x="2" y="4" width="20" height="14" rx="2.5"/><path d="M8 21h8m-4-3v3"/></svg>
        <div>
          <div class="row-name">{{ device.device_name }}</div>
          <div class="row-id">{{ device.id }}</div>
        </div>
      </div>
      <span class="badge" :class="{ online: device.status === 'online' }">{{ label(device.status === 'online' ? 'Online' : 'Offline') }}</span>
      <div class="row-version">
        <span class="version-label">{{ release(device).label }}</span>
        <a v-if="release(device).href" class="version-update" :href="release(device).href" target="_blank" rel="noreferrer">{{ release(device).link }}</a>
        <span v-if="release(device).status" class="version-status">{{ release(device).status }}</span>
      </div>
      <div class="inline">
        <button v-if="device.status === 'online'" type="button" class="quiet" :disabled="pending.has(key('disconnect', device.id))" @click="perform('disconnect',device)">
          <svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2v10m-5-7a9 9 0 1 0 10 0"/></svg>
          {{ label('Disconnect') }}
        </button>
        <button type="button" class="quiet danger" :disabled="pending.has(key('revoke', device.id))" @click="perform('revoke',device)">
          <svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 6h16M9 6V3h6v3M6 6l1 13a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2l1-13m-8 4v7m4-7v7"/></svg>
          {{ label('Revoke') }}
        </button>
      </div>
    </div>
  </template>
</template>
