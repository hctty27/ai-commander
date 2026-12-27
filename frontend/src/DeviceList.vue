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
  <p v-if="!devices.length" class="empty">{{ label('No devices yet. Pair a device to get started.') }}</p>
  <div v-for="device in devices" :key="device.id" class="row">
    <div class="row-info">
      <div class="row-name">{{ device.device_name }}</div>
      <div class="row-id">{{ device.id }}</div>
      <div class="row-version">
        <span class="version-label">{{ release(device).label }}</span>
        <a v-if="release(device).href" class="version-update" :href="release(device).href">{{ release(device).link }}</a>
        <span v-if="release(device).status" class="version-status">{{ release(device).status }}</span>
      </div>
    </div>
    <span class="badge" :class="{ online: device.status === 'online' }">{{ label(device.status === 'online' ? 'Online' : 'Offline') }}</span>
    <div class="inline">
      <button v-if="device.status === 'online'" type="button" class="ghost" :disabled="pending.has(key('disconnect', device.id))" @click="perform('disconnect',device)">{{ label('Disconnect') }}</button>
      <button type="button" class="danger" :disabled="pending.has(key('revoke', device.id))" @click="perform('revoke',device)">{{ label('Revoke') }}</button>
    </div>
  </div>
</template>
