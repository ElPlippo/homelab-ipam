<script setup>
import { onMounted, onBeforeUnmount } from 'vue'
const props = defineProps({ title: String, wide: Boolean, error: String, busy: Boolean, okLabel: { type: String, default: 'Sichern' },
  danger: Boolean, hideOk: Boolean, hideCancel: Boolean, cancelLabel: { type: String, default: 'Abbrechen' } })
const emit = defineEmits(['close', 'ok'])
function key(e) {
  if (e.key === 'Escape') emit('close')
  if (e.key === 'Enter' && (e.metaKey || e.ctrlKey) && !props.hideOk) emit('ok')
}
onMounted(() => window.addEventListener('keydown', key))
onBeforeUnmount(() => window.removeEventListener('keydown', key))
</script>
<template>
  <Teleport to="body">
  <div class="sheet-backdrop" @mousedown.self="emit('close')">
    <form class="sheet" :class="{ wide }" @submit.prevent="!hideOk && emit('ok')">
      <div class="sheet-head"><h3>{{ title }}</h3></div>
      <div class="sheet-body">
        <slot />
        <div v-if="error" class="error-box" style="margin-top:12px">{{ error }}</div>
      </div>
      <div class="sheet-foot">
        <slot name="left" />
        <span class="grow" />
        <button v-if="!hideCancel" type="button" class="btn" @click="emit('close')">{{ cancelLabel }}</button>
        <slot name="actions" />
        <button v-if="!hideOk" type="submit" class="btn" :class="danger ? 'danger filled' : 'primary'" :disabled="busy">{{ busy ? 'Bitte warten…' : okLabel }}</button>
      </div>
    </form>
  </div>
  </Teleport>
</template>
