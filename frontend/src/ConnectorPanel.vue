<script setup lang="ts">
const props=defineProps<{locale:string;endpoint:string;local:boolean;translate:(key:string)=>string;copy:(endpoint:string)=>Promise<void>}>()
const t=(key:string)=>{void props.locale;return props.translate(key)}
</script>
<template>
  <label for="endpoint">{{ t('MCP server URL') }}</label>
  <div class="inline">
    <input id="endpoint" :value="endpoint" readonly>
    <button id="copy-endpoint" type="button" class="ghost" @click="copy(endpoint)">{{ t('Copy') }}</button>
  </div>
  <p class="notice" id="endpoint-notice">{{ t(local?'This preview uses a loopback address. Public deployment is not enabled.':'Copy this URL when adding a remote MCP connector.') }}</p>
</template>
