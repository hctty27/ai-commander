<script setup lang="ts">
const props=defineProps<{locale:string;endpoint:string;local:boolean;translate:(key:string)=>string;copy:(endpoint:string)=>Promise<void>}>()
const t=(key:string)=>{void props.locale;return props.translate(key)}
</script>
<template>
  <label for="endpoint">{{ t('MCP server URL') }}</label>
  <div class="endpoint-field">
    <input id="endpoint" :value="endpoint" aria-describedby="endpoint-notice" readonly @focus="($event.target as HTMLInputElement).select()">
    <button id="copy-endpoint" type="button" class="quiet" @click="copy(endpoint)">
      <svg aria-hidden="true" class="icon" viewBox="0 0 24 24"><rect x="8" y="8" width="13" height="13" rx="2.5"/><path d="M15 5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2"/></svg>
      {{ t('Copy') }}
    </button>
  </div>
  <p class="subtle" id="endpoint-notice">{{ t(local?'This preview uses a loopback address. Public deployment is not enabled.':'Copy this URL when adding a remote MCP connector.') }}</p>
</template>
