<script setup>
const model = defineModel({ type: Boolean })
defineProps({ disabled: Boolean })
</script>
<template>
  <label class="switch"><input type="checkbox" v-model="model" :disabled="disabled"><span /></label>
</template>
