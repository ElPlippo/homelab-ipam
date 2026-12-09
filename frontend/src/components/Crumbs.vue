<script setup>
import Icon from './Icon.vue'
import Cidr from './Cidr.vue'
defineProps({ path: { type: Array, default: () => [] } })
</script>
<template>
  <nav class="crumbs">
    <router-link to="/ipam" style="font-family:var(--font);font-size:13px">Adressraum</router-link>
    <template v-for="b in path" :key="b.id">
      <Icon name="chevron" />
      <router-link :to="`/ipam/block/${b.id}`" :title="b.name"><Cidr :value="b.cidr" /></router-link>
    </template>
  </nav>
</template>
