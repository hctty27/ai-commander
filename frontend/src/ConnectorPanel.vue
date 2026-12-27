<script setup lang="ts">
import { watch } from 'vue'
import { useCopyFeedback } from './copy-feedback'
const props=defineProps<{locale:string;endpoint:string;local:boolean;translate:(key:string)=>string;copy:(endpoint:string)=>Promise<boolean>}>()
const t=(key:string)=>{void props.locale;return props.translate(key)}
const {copied,copyValue,resetCopy}=useCopyFeedback(value=>props.copy(value))
watch(()=>props.endpoint,resetCopy)
</script>
<template>
  <label for="endpoint">{{ t('MCP server URL') }}</label>
  <div class="endpoint-field">
    <input id="endpoint" :value="endpoint" :aria-describedby="local?'endpoint-notice':undefined" readonly @focus="($event.target as HTMLInputElement).select()">
    <button id="copy-endpoint" type="button" class="quiet" @click="copyValue(endpoint)">
      <svg aria-hidden="true" class="icon" viewBox="0 0 24 24"><rect x="8" y="8" width="13" height="13" rx="2.5"/><path d="M15 5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2"/></svg>
      <span aria-live="polite">{{ t(copied?'Copied':'Copy') }}</span>
    </button>
  </div>
  <p v-if="local" class="subtle" id="endpoint-notice">{{ t('This preview uses a loopback address. Public deployment is not enabled.') }}</p>
</template>
