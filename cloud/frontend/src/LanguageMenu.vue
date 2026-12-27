<script setup lang="ts">
import { DropdownMenuRoot, DropdownMenuTrigger, DropdownMenuPortal, DropdownMenuContent, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuItemIndicator } from 'reka-ui'
type Locale = 'en' | 'zh-CN'
const props = defineProps<{ locale: Locale }>()
const emit = defineEmits<{ change: [locale: Locale] }>()
function choose(value: string) {
  if (value === 'en' || value === 'zh-CN') emit('change', value)
}
</script>

<template>
  <DropdownMenuRoot :modal="false">
    <DropdownMenuTrigger id="language-trigger" class="locale-trigger quiet inline-flex items-center" :aria-label="props.locale === 'zh-CN' ? '语言' : 'Language'">
      <svg viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="1.7" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 4 6 4 9s-1 6-4 9c-3-3-4-6-4-9s1-6 4-9Z"/></svg>
      <span>{{ props.locale === 'zh-CN' ? '中文' : 'EN' }}</span>
      <svg class="locale-chevron" width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m4 6 4 4 4-4"/></svg>
    </DropdownMenuTrigger>
    <DropdownMenuPortal>
      <DropdownMenuContent class="locale-menu" align="end" :side-offset="8" :collision-padding="12">
        <DropdownMenuRadioGroup :model-value="props.locale" @update:model-value="choose">
          <DropdownMenuRadioItem id="lang-en" class="locale-option" value="en" lang="en">
            English <DropdownMenuItemIndicator class="locale-check" aria-hidden="true">✓</DropdownMenuItemIndicator>
          </DropdownMenuRadioItem>
          <DropdownMenuRadioItem id="lang-zh" class="locale-option" value="zh-CN" lang="zh-CN">
            简体中文 <DropdownMenuItemIndicator class="locale-check" aria-hidden="true">✓</DropdownMenuItemIndicator>
          </DropdownMenuRadioItem>
        </DropdownMenuRadioGroup>
      </DropdownMenuContent>
    </DropdownMenuPortal>
  </DropdownMenuRoot>
</template>
