<script setup>
import { ref, computed, onMounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import Icon from '../components/Icon.vue'
import TreeNode from '../components/TreeNode.vue'
import NetworkSheet from '../components/NetworkSheet.vue'
import BlockSheet from '../components/BlockSheet.vue'
import NetworkDetail from '../components/NetworkDetail.vue'
import BlockDetail from '../components/BlockDetail.vue'
import { get, can } from '../api.js'

const route = useRoute(), router = useRouter()
const tree = ref([]), filter = ref(''), open = ref({}), loading = ref(true)
const fam = ref(localStorage.getItem('ipam-tree-fam') || 'all')
const sheet = ref(null)   // {type:'network'|'block', preset}
try { open.value = JSON.parse(localStorage.getItem('ipam-tree-open') || '{}') } catch { /* ignore */ }

async function load() {
  try { tree.value = await get('/ipam/tree') } finally { loading.value = false }
}
onMounted(load)
const selKey = computed(() => route.params.kind === 'network' ? 'n' + route.params.id : route.params.kind === 'block' ? 'b' + route.params.id : null)
function select(node) { router.push(`/ipam/${node.kind}/${node.id}`) }
function toggle(k) {
  open.value[k] = open.value[k] === false
  try { localStorage.setItem('ipam-tree-open', JSON.stringify(open.value)) } catch { /* ignore */ }
}
function setFam(f) { fam.value = f; try { localStorage.setItem('ipam-tree-fam', f) } catch { /* ignore */ } }

// Pfad (Vorfahren-Blöcke) und Knoten zum ausgewählten Eintrag
function findPath(nodes, kind, id, path = []) {
  for (const n of nodes) {
    if (n.kind === kind && n.id === id) return { node: n, path }
    if (n.kind === 'block') { const r = findPath(n.children, kind, id, [...path, n]); if (r) return r }
  }
  return null
}
const found = computed(() => route.params.kind ? findPath(tree.value, route.params.kind, +route.params.id) : null)
const selBlock = computed(() => route.params.kind === 'block' ? found.value?.node : null)

const roots = computed(() => fam.value === 'all' ? tree.value : tree.value.filter(n => (n.family ?? (n.cidr.includes(':') ? 6 : 4)) === +fam.value))
const totals = computed(() => {
  let b = 0, n = 0
  const walk = (ns) => ns.forEach(x => { if (x.kind === 'block') { b++; walk(x.children) } else n++ })
  walk(tree.value)
  return { b, n }
})
function saved(r, kind) {
  sheet.value = null
  load()
  if (r) router.push(`/ipam/${kind}/${r.id}`)
}
function onChanged(evt) {
  load()
  if (evt === 'deleted') router.push('/ipam')
}
</script>
<template>
  <div class="toolbar">
    <div><div class="title">Adressraum</div><div class="subtitle">{{ totals.b }} Blöcke, {{ totals.n }} Netze</div></div>
    <span class="grow" />
    <template v-if="can.edit()">
      <button class="btn" @click="sheet = { type: 'block', preset: null }"><Icon name="folder" /> Neuer Block</button>
      <button class="btn primary" @click="sheet = { type: 'network', preset: null }"><Icon name="plus" /> Neues Netz</button>
    </template>
  </div>
  <div class="content flush">
    <aside class="split-left">
      <div class="tree-head stack" style="gap:8px">
        <div class="search"><Icon name="search" /><input class="input" v-model="filter" placeholder="CIDR, Name oder VLAN"></div>
        <div class="segmented" style="width:100%">
          <button v-for="f in [['all', 'Alle'], ['4', 'IPv4'], ['6', 'IPv6']]" :key="f[0]" :class="{ on: fam === f[0] }" style="flex:1;justify-content:center"
            @click="setFam(f[0])">{{ f[1] }}</button>
        </div>
      </div>
      <div class="tree-body">
        <TreeNode v-for="n in roots" :key="(n.kind === 'block' ? 'b' : 'n') + n.id" :node="n" :selected="selKey" :open="open" :filter="filter"
          @select="select" @toggle="toggle" />
        <div v-if="!loading && !tree.length" class="empty">
          <Icon name="layers" /><div class="t">Noch kein Adressraum</div>
          <div class="small" style="margin-top:4px">Lege einen Block wie 10.0.0.0/8 an und darin die Netze</div>
        </div>
        <div v-else-if="!loading && !roots.length" class="empty small">Keine IPv{{ fam }}-Einträge</div>
      </div>
    </aside>
    <div class="split-right">
      <NetworkDetail v-if="route.params.kind === 'network'" :id="+route.params.id" :key="'n' + route.params.id" :path="found?.path || []" @changed="onChanged" />
      <BlockDetail v-else-if="selBlock" :block="selBlock" :path="found?.path || []" :key="'b' + route.params.id" @changed="onChanged"
        @create-network="cidr => sheet = { type: 'network', preset: { cidr } }" @create-block="cidr => sheet = { type: 'block', preset: { cidr } }" />
      <div v-else-if="!loading" class="empty" style="padding-top:120px;max-width:480px;margin:0 auto">
        <Icon name="layers" />
        <div class="t">Block oder Netz auswählen</div>
        <p class="small">Blöcke wie 10.0.0.0/8 oder 192.168.0.0/16 fassen Netze zusammen und lassen sich beliebig tief verschachteln. In einem Netz pflegst du Adressen, Hosts, DHCP-Bereiche und Reservierungen.</p>
      </div>
    </div>
  </div>
  <NetworkSheet v-if="sheet?.type === 'network'" :preset="sheet.preset" @close="sheet = null" @saved="r => saved(r, 'network')" />
  <BlockSheet v-if="sheet?.type === 'block'" :preset="sheet.preset" @close="sheet = null" @saved="r => saved(r, 'block')" />
</template>
