<script setup>
import { computed } from 'vue'
import { splitCidr } from '../ipnet.js'
const props = defineProps({ value: String })
const parts = computed(() => splitCidr(props.value || ''))
</script>
<template><span class="mono nowrap">{{ parts[0] }}<span class="pfx">{{ parts[1] }}</span></span></template>
