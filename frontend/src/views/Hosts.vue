<script setup>
import { ref, onMounted, computed } from 'vue'
import Icon from '../components/Icon.vue'
import HostSheet from '../components/HostSheet.vue'
import { get, can, fmtDate } from '../api.js'

const hosts = ref([]), q = ref(''), sheet = ref(null), loading = ref(true)
async function load() { try { hosts.value = await get('/hosts') } finally { loading.value = false } }
onMounted(load)
const list = computed(() => {
  const s = q.value.toLowerCase()
  if (!s) return hosts.value
  return hosts.value.filter(h => (h.fqdn + ' ' + h.description + ' ' + h.aliases.join(' ') + ' ' + h.addresses.map(a => a.ip + ' ' + (a.mac || '')).join(' ')).toLowerCase().includes(s))
})
async function open(h) { sheet.value = { host: await get(`/hosts/${h.id}`) } }
</script>
<template>
  <div class="toolbar">
    <div><div class="title">Hosts</div><div class="subtitle">{{ hosts.length }} Host-Einträge (DNS + DHCP)</div></div>
    <span class="grow" />
    <div class="search" style="width:260px"><Icon name="search" /><input class="input" v-model="q" placeholder="Name, IP, MAC suchen"></div>
    <a class="btn" href="/api/export/csv/hosts"><Icon name="download" /> CSV</a>
    <button v-if="can.edit()" class="btn primary" @click="sheet = { preset: null }"><Icon name="plus" /> Neuer Host</button>
  </div>
  <div class="content">
    <div class="table-wrap">
      <table class="list">
        <thead><tr><th>Name</th><th>Adressen</th><th>MAC</th><th>DHCP</th><th>DNS</th><th>Aliase</th><th>Beschreibung</th><th>Geändert</th></tr></thead>
        <tbody>
          <tr v-for="h in list" :key="h.id" class="click" @click="can.edit() && open(h)">
            <td><b>{{ h.fqdn }}</b></td>
            <td class="mono">{{ h.addresses.map(a => a.ip).join(', ') }}</td>
            <td class="mono muted">{{ h.addresses.map(a => a.mac).filter(Boolean).join(', ') }}</td>
            <td><span v-if="h.addresses.some(a => a.dhcp)" class="badge green">Reservierung</span></td>
            <td><span v-if="h.dns_enabled && h.zone" class="badge blue">A{{ h.create_ptr ? ' + PTR' : '' }}</span><span v-else class="badge">aus</span></td>
            <td class="muted">{{ h.aliases.join(', ') }}</td>
            <td class="muted" style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">{{ h.description }}</td>
            <td class="faint small nowrap">{{ fmtDate(h.updated_at) }}</td>
          </tr>
          <tr v-if="!list.length && !loading"><td colspan="8" class="empty"><Icon name="server" /><div>Keine Hosts{{ q ? ' gefunden' : '' }}.</div>
            <div class="small" v-if="!q">Hosts lassen sich hier oder direkt über eine freie Adresse im Adressraum anlegen.</div></td></tr>
        </tbody>
      </table>
    </div>
  </div>
  <HostSheet v-if="sheet" :host="sheet.host" :preset="sheet.preset" @close="sheet = null" @saved="sheet = null; load()" />
</template>
