<script setup>
import { computed } from 'vue'
import Icon from './Icon.vue'
import Cidr from './Cidr.vue'
const props = defineProps({ node: Object, depth: { type: Number, default: 0 }, selected: String, open: Object, filter: String })
const emit = defineEmits(['select', 'toggle'])
const key = computed(() => (props.node.kind === 'block' ? 'b' : 'n') + props.node.id)
const isBlock = computed(() => props.node.kind === 'block')
// Beim Filtern immer aufklappen, damit Treffer sichtbar sind
const isOpen = computed(() => !!props.filter || props.open[key.value] !== false)
function matches(n) {
  const f = (props.filter || '').toLowerCase()
  if (!f) return true
  if ((n.cidr + ' ' + (n.name || '') + ' ' + (n.vlan?.vid ?? '') + ' ' + (n.vlan?.name ?? '')).toLowerCase().includes(f)) return true
  return (n.children || []).some(matches)
}
const util = computed(() => {
  const n = props.node
  const v = isBlock.value ? n.allocation : n.utilization
  if (v == null) return n.kind === 'network' && n.used != null ? { text: String(n.used), cls: '' } : null
  return { text: Math.round(v) + ' %', cls: v > 90 ? 'crit' : v > 75 ? 'warn' : '' }
})
const title = computed(() => {
  const n = props.node, parts = [n.cidr]
  if (n.name) parts.push(n.name)
  if (n.vlan) parts.push(`VLAN ${n.vlan.vid} ${n.vlan.name}`)
  if (isBlock.value) parts.push(`${n.allocation} % durch Netze belegt`)
  else if (n.utilization != null) parts.push(`${n.used} von ${n.total} Adressen belegt`)
  return parts.join(' · ')
})
</script>
<template>
  <template v-if="matches(node)">
    <div class="tree-row" :class="{ sel: selected === key }" :title="title" tabindex="0"
      @click="emit('select', node)" @keydown.enter="emit('select', node)"
      @keydown.right="isBlock && !isOpen && emit('toggle', key)" @keydown.left="isBlock && isOpen && emit('toggle', key)">
      <svg v-if="isBlock" class="chev" :class="{ open: isOpen }" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8"
        stroke-linecap="round" stroke-linejoin="round" @click.stop="emit('toggle', key)"><path d="M8 5l5 5-5 5" /></svg>
      <span v-else style="width:16px;flex:none" />
      <Icon :name="isBlock ? 'folder' : 'network'" class="k" />
      <span class="cidr"><Cidr :value="node.cidr" /></span>
      <span class="nm">{{ node.name }}</span>
      <span v-if="util" class="util" :class="util.cls">{{ util.text }}</span>
    </div>
    <div v-if="isBlock && isOpen && node.children.length" class="tree-guide">
      <TreeNode v-for="c in node.children" :key="(c.kind === 'block' ? 'b' : 'n') + c.id" :node="c" :depth="depth + 1" :selected="selected"
        :open="open" :filter="filter" @select="emit('select', $event)" @toggle="emit('toggle', $event)" />
    </div>
  </template>
</template>
