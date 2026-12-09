<script setup>
import Sheet from './Sheet.vue'
defineProps({ title: String, text: String, okLabel: { type: String, default: 'Löschen' }, busy: Boolean, error: String })
const emit = defineEmits(['close', 'ok'])
</script>
<template>
  <Sheet :title="title" :ok-label="okLabel" danger :busy="busy" :error="error" @close="emit('close')" @ok="emit('ok')">
    <p class="muted" style="white-space:pre-wrap">{{ text }}</p>
  </Sheet>
</template>
