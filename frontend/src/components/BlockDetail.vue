<script setup>
import { ref, computed } from 'vue'
import { useRouter } from 'vue-router'
import Icon from './Icon.vue'
import Cidr from './Cidr.vue'
import Crumbs from './Crumbs.vue'
import BlockSheet from './BlockSheet.vue'
import Confirm from './Confirm.vue'
import { get, del, toast, can, fmtNum } from '../api.js'
import { blockMap, parseCidr } from '../ipnet.js'

const props = defineProps({ block: Object, path: { type: Array, default: () => [] } })
const emit = defineEmits(['changed', 'create-network', 'create-block'])
const router = useRouter()
const edit = ref(false), confirm = ref(false), err = ref('')
const v6 = computed(() => props.block.family === 6)
const prefix = ref(v6.value ? 64 : 24)
const free = ref(null)
const prefixes = computed(() => {
  const base = +props.block.cidr.split('/')[1], max = v6.value ? 128 : 30, out = []
  for (let p = base + 1; p <= max; p++) if (!v6.value || p % 4 === 0 || p === 64) out.push(p)
  return out
})
async function findFree() {
  try { free.value = await get(`/blocks/${props.block.id}/free?prefix=${prefix.value}&limit=10`) } catch (e) { toast('Fehler', e.message, 'error') }
}
async function remove() {
  try { await del(`/blocks/${props.block.id}`); toast('Block gelöscht', props.block.cidr); emit('changed', 'deleted') }
  catch (e) { err.value = e.message }
}

const children = computed(() => {
  const c = [...props.block.children]
  return c.sort((a, b) => { const pa = parseCidr(a.cidr).base, pb = parseCidr(b.cidr).base; return pa < pb ? -1 : pa > pb ? 1 : 0 })
})
const nNets = computed(() => props.block.children.filter(c => c.kind === 'network').length)
const nBlocks = computed(() => props.block.children.length - nNets.value)
const size = computed(() => {
  const p = parseCidr(props.block.cidr)
  return v6.value ? `/${p.len}` : fmtNum(Number(p.size))
})
const sizeSub = computed(() => {
  const p = parseCidr(props.block.cidr)
  if (!v6.value) return 'Adressen'
  return p.len <= 64 ? `${fmtNum(2 ** (64 - p.len))} × /64` : 'Präfix'
})

// Karte des Blocks: gleich große Zellen, farbig nach Belegung
const map = computed(() => blockMap(props.block, props.block.children))
function cellTitle(c) {
  if (c.state === 'free') return `${c.cidr} · frei${can.edit() ? ' · klicken zum Anlegen' : ''}`
  if (c.state === 'partial') return `${c.cidr} · teilweise belegt: ${c.children.map(x => x.cidr + (x.name ? ' ' + x.name : '')).join(', ')}`
  return `${c.child.cidr}${c.child.name ? ' · ' + c.child.name : ''}`
}
function cellClick(c) {
  if (c.child) router.push(`/ipam/${c.child.kind}/${c.child.id}`)
  else if (c.state === 'free' && can.edit()) emit('create-network', c.cidr)
}
const axis = computed(() => {
  const cells = map.value.cells
  return cells.length ? [cells[0].cidr, cells[cells.length - 1].cidr] : []
})
function utilOf(c) { return c.kind === 'block' ? c.allocation : c.utilization }
</script>
<template>
  <Crumbs :path="path" />
  <header class="detail-head">
    <div class="grow" style="min-width:0">
      <h1><Cidr :value="block.cidr" /></h1>
      <div class="name">{{ block.name || 'Block ohne Namen' }}</div>
      <p v-if="block.description" class="muted" style="margin:8px 0 0;max-width:720px">{{ block.description }}</p>
    </div>
    <template v-if="can.edit()">
      <button class="btn" @click="edit = true"><Icon name="pencil" /> Bearbeiten</button>
      <button class="btn icon danger" title="Block löschen" @click="confirm = true"><Icon name="trash" /></button>
    </template>
  </header>

  <div class="stats">
    <div class="stat"><div class="lbl">Größe</div><div class="val">{{ size }}</div><div class="sub">{{ sizeSub }}</div></div>
    <div class="stat"><div class="lbl">Durch Netze belegt</div><div class="val">{{ block.allocation }} %</div>
      <div class="sub">{{ block.allocation > 0 ? 'des Blocks' : 'noch ungenutzt' }}</div></div>
    <div class="stat"><div class="lbl">Netze</div><div class="val">{{ nNets }}</div><div class="sub">direkt in diesem Block</div></div>
    <div class="stat"><div class="lbl">Unterblöcke</div><div class="val">{{ nBlocks }}</div><div class="sub">{{ nBlocks ? 'mit eigenen Netzen' : 'keine' }}</div></div>
  </div>

  <h2>Aufteilung</h2>
  <div class="blockmap">
    <div class="row" style="margin-bottom:16px">
      <div class="grow small muted">Jede Zelle ist ein <span class="mono">/{{ map.cellLen }}</span><template v-if="can.edit()">, ein Klick auf eine freie Zelle legt dort ein Netz an</template></div>
      <div class="legend" style="margin:0">
        <span><i class="st-host" />Netz</span>
        <span><i style="background:var(--st-block)" />Unterblock</span>
        <span><i style="background:linear-gradient(to top, var(--st-host) 50%, var(--st-free) 50%)" />teilweise</span>
        <span><i class="st-frei" />frei</span>
      </div>
    </div>
    <div class="grid" :style="{ gridTemplateColumns: `repeat(${map.cols}, minmax(0, 1fr))` }">
      <button v-for="c in map.cells" :key="c.cidr" class="cell" :class="c.state" :title="cellTitle(c)"
        :disabled="c.state === 'free' && !can.edit()" @click="cellClick(c)">
        <i v-if="c.state === 'partial'" :style="{ height: Math.max(12, c.share * 100) + '%' }" />
        <span>{{ c.label }}</span>
      </button>
    </div>
    <div class="axis"><span>{{ axis[0] }}</span><span>{{ axis[1] }}</span></div>
  </div>

  <h2>Inhalt</h2>
  <div class="table-wrap">
    <table class="list">
      <thead><tr><th style="width:200px">Präfix</th><th>Name</th><th>VLAN</th><th>DHCP</th><th style="width:28%">Belegung</th></tr></thead>
      <tbody>
        <tr v-for="c in children" :key="c.kind + c.id" class="click" @click="router.push(`/ipam/${c.kind}/${c.id}`)">
          <td><span class="row" style="gap:8px"><Icon :name="c.kind === 'block' ? 'folder' : 'network'" style="width:16px;height:16px;color:var(--text-3)" /><Cidr :value="c.cidr" /></span></td>
          <td>{{ c.name }}</td>
          <td class="muted">{{ c.vlan ? c.vlan.vid + ' · ' + c.vlan.name : '' }}</td>
          <td><span v-if="c.kind === 'network'" class="row" style="gap:8px"><span class="dot" :class="{ green: c.dhcp_enabled }" /><span :class="c.dhcp_enabled ? '' : 'faint'">{{ c.dhcp_enabled ? 'aktiv' : 'aus' }}</span></span></td>
          <td>
            <div v-if="utilOf(c) != null" class="meter"><div class="bar" :class="{ warn: utilOf(c) > 75, crit: utilOf(c) > 90 }"><i :style="{ width: utilOf(c) + '%' }" /></div>
              <span>{{ c.kind === 'block' ? c.allocation + ' %' : c.used + ' / ' + c.total }}</span></div>
            <span v-else class="small muted mono">{{ c.used }} belegt</span>
          </td>
        </tr>
        <tr v-if="!children.length"><td colspan="5" class="empty">Dieser Block ist noch leer</td></tr>
      </tbody>
    </table>
  </div>

  <h2>Freies Netz finden</h2>
  <div class="row">
    <span class="muted">Größe</span>
    <select class="input mono" v-model.number="prefix" style="width:96px"><option v-for="p in prefixes" :key="p" :value="p">/{{ p }}</option></select>
    <button class="btn" @click="findFree"><Icon name="search" /> Suchen</button>
  </div>
  <div v-if="free" class="table-wrap" style="margin-top:12px;max-width:640px">
    <table class="list">
      <tbody>
        <tr v-for="f in free" :key="f"><td><Cidr :value="f" /></td>
          <td class="actions" v-if="can.edit()">
            <button class="btn sm" @click="emit('create-network', f)">Als Netz anlegen</button>
            <button class="btn plain sm" @click="emit('create-block', f)">Als Block</button>
          </td></tr>
        <tr v-if="!free.length"><td class="empty">Kein freier Bereich dieser Größe</td></tr>
      </tbody>
    </table>
  </div>
  <BlockSheet v-if="edit" :block="block" @close="edit = false" @saved="edit = false; emit('changed')" />
  <Confirm v-if="confirm" title="Block löschen?" :error="err" :text="`Der Block ${block.cidr} wird gelöscht. Enthaltene Netze und Blöcke bleiben erhalten und rücken eine Ebene höher.`"
    @close="confirm = false" @ok="remove" />
</template>
