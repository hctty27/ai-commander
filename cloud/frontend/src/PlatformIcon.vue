<script setup lang="ts">
import { computed } from 'vue'
const props=defineProps<{platform?:string;decorative?:boolean}>()
const known=computed(()=>props.platform==='linux'||props.platform==='windows')
</script>
<template>
  <svg class="icon" viewBox="0 0 24 24"
       :role="known&&!decorative?'img':undefined"
       :aria-label="known&&!decorative?(platform==='linux'?'Linux':'Windows'):undefined"
       :aria-hidden="(!known||decorative)?'true':undefined">
    <path v-if="platform==='windows'" fill="currentColor" stroke="none" d="M3 3h8v8H3zm10 0h8v8h-8zM3 13h8v8H3zm10 0h8v8h-8z"/>
    <g v-else-if="platform==='linux'">
      <path d="M8 8.5V6a4 4 0 0 1 8 0v2.5c2 2 3 5 3 8 0 2.7-2 4.5-5 4.5h-4c-3 0-5-1.8-5-4.5 0-3 1-6 3-8Z"/>
      <ellipse cx="12" cy="14.6" rx="4.1" ry="5.2"/>
      <path d="m10.4 8 1.6 1.1L13.6 8M6.5 19.5 4 21.5h5m8.5-2 2.5 2h-5"/>
      <circle cx="10.4" cy="6.2" r=".7" fill="currentColor" stroke="none"/>
      <circle cx="13.6" cy="6.2" r=".7" fill="currentColor" stroke="none"/>
    </g>
    <g v-else><rect x="2" y="4" width="20" height="14" rx="2.5"/><path d="M8 21h8m-4-3v3"/></g>
  </svg>
</template>
