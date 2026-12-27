<script setup lang="ts">
import { computed } from 'vue'
import { DropdownMenuRoot, DropdownMenuTrigger, DropdownMenuPortal, DropdownMenuContent, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuItemIndicator } from 'reka-ui'
type Theme = 'system' | 'light' | 'dark'
const props=defineProps<{locale:'en'|'zh-CN';mode:Theme}>()
const emit=defineEmits<{change:[value:Theme]}>()
const labels=computed(()=>props.locale==='zh-CN'?{theme:'主题',system:'跟随系统',light:'浅色',dark:'深色'}:{theme:'Theme',system:'Follow system',light:'Light',dark:'Dark'})
const options:Theme[]=['system','light','dark']
const label=computed(()=>labels.value.theme+': '+labels.value[props.mode])
function choose(value:string){if(value==='system'||value==='light'||value==='dark')emit('change',value)}
</script>
<template>
  <DropdownMenuRoot :modal="false">
    <DropdownMenuTrigger id="theme-trigger" class="theme-trigger quiet" :aria-label="label" :title="label">
      <svg class="icon" aria-hidden="true" width="18" height="18" viewBox="0 0 24 24">
        <g v-if="mode==='system'"><rect x="3" y="4" width="18" height="13" rx="2"/><path d="M8 21h8m-4-4v4"/></g>
        <g v-else-if="mode==='light'"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M2 12h2m16 0h2M4.9 4.9l1.4 1.4m11.4 11.4 1.4 1.4m0-14.2-1.4 1.4M6.3 17.7l-1.4 1.4"/></g>
        <path v-else d="M20.8 14.2A8.8 8.8 0 0 1 9.8 3.2a9 9 0 1 0 11 11Z"/>
      </svg>
    </DropdownMenuTrigger>
    <DropdownMenuPortal>
      <DropdownMenuContent class="locale-menu" align="end" :side-offset="8" :collision-padding="12">
        <DropdownMenuRadioGroup :model-value="mode" @update:model-value="choose">
          <DropdownMenuRadioItem v-for="option in options" :key="option" :id="'theme-'+option" class="locale-option" :value="option">
            {{ labels[option] }} <DropdownMenuItemIndicator class="locale-check" aria-hidden="true">✓</DropdownMenuItemIndicator>
          </DropdownMenuRadioItem>
        </DropdownMenuRadioGroup>
      </DropdownMenuContent>
    </DropdownMenuPortal>
  </DropdownMenuRoot>
</template>
