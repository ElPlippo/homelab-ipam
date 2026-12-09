<script setup>
import { ref, onMounted, computed, watch } from 'vue'
import { useRoute } from 'vue-router'
import Icon from '../components/Icon.vue'
import Sheet from '../components/Sheet.vue'
import { get, post, del, toast, can, fmtDate, fmtDuration } from '../api.js'

const route = useRoute()
const fam = ref(+(route.query.family || 4)), netId = ref(route.query.network ? +route.query.network : null)
const leases = ref([]), nets = ref([]), zones = ref([]), q = ref(''), err = ref(''), loading = ref(false)
const conv = ref(null), busy = ref(false)
async function load() {
  loading.value = true; err.value = ''
  try { leases.value = await get(`/dhcp/leases?family=${fam.value}${netId.value ? '&network_id=' + netId.value : ''}`) }
  catch (e) { err.value = e.message; leases.value = [] } finally { loading.value = false }
}
onMounted(async () => {
  load()
  ;[nets.value, zones.value] = await Promise.all([get('/networks'), get('/dns/zones')])
})
watch([fam, netId], load)
const list = computed(() => {
  const s = q.value.toLowerCase()
  return s ? leases.value.filter(l => (l.ip + ' ' + (l.mac || '') + ' ' + (l.duid || '') + ' ' + l.hostname).toLowerCase().includes(s)) : leases.value
})
const fnets = computed(() => nets.value.filter(n => n.family === fam.value))
function openConv(l) {
  const net = nets.value.find(n => n.id === l.network_id)
  conv.value = { lease: l, name: (l.hostname || '').split('.')[0], zone_id: net?.zone_id || null, keep_ip: false, description: '' }
  err.value = ''
}
async function convert() {
  busy.value = true; err.value = ''
  try {
    const r = await post(`/dhcp/leases/${fam.value}/${conv.value.lease.ip}/to-host`, { name: conv.value.name, zone_id: conv.value.zone_id, keep_ip: conv.value.keep_ip, description: conv.value.description })
    toast('Host angelegt', `${r.fqdn} → ${r.addresses[0].ip}`); conv.value = null; load()
  } catch (e) { err.value = e.message } finally { busy.value = false }
}
async function release(l) {
  try { await del(`/dhcp/leases/${fam.value}/${l.ip}`); toast('Lease freigegeben', l.ip); load() } catch (e) { toast('Fehler', e.message, 'error') }
}
const stateBadge = { aktiv: 'green', abgelehnt: 'red', abgelaufen: '', freigegeben: '' }
</script>
<template>
  <div class="toolbar">
    <div><div class="title">DHCP-Leases</div><div class="subtitle">{{ leases.length }} Leases (Kea DHCPv{{ fam }})</div></div>
    <span class="grow" />
    <div class="segmented"><button :class="{ on: fam === 4 }" @click="fam = 4; netId = null">IPv4</button><button :class="{ on: fam === 6 }" @click="fam = 6; netId = null">IPv6</button></div>
    <select class="input" v-model="netId" style="width:220px"><option :value="null">Alle Netze</option><option v-for="n in fnets" :key="n.id" :value="n.id">{{ n.cidr }} {{ n.name }}</option></select>
    <div class="search" style="width:200px"><Icon name="search" /><input class="input" v-model="q" placeholder="IP, MAC, Name"></div>
    <button class="btn icon" @click="load"><Icon name="refresh" /></button>
  </div>
  <div class="content">
    <div v-if="err" class="error-box" style="margin-bottom:12px">{{ err }}</div>
    <div class="table-wrap">
      <table class="list">
        <thead><tr><th>Adresse</th><th>{{ fam === 4 ? 'MAC' : 'DUID' }}</th><th>Hostname</th><th>Netz</th><th>Status</th><th>Läuft ab</th><th>Typ</th><th /></tr></thead>
        <tbody>
          <tr v-for="l in list" :key="l.ip + (l.iaid || '')">
            <td class="mono">{{ l.ip }}</td><td class="mono small muted">{{ fam === 4 ? l.mac : l.duid }}</td><td>{{ l.hostname }}</td>
            <td><router-link v-if="l.network_id" :to="'/ipam/network/' + l.network_id" class="mono small">{{ l.network }}</router-link></td>
            <td><span class="badge" :class="stateBadge[l.state]">{{ l.state }}</span></td>
            <td class="small nowrap">{{ fmtDate(l.expires) }} <span class="faint">({{ fmtDuration(l.remaining) }})</span></td>
            <td><span v-if="l.reserved" class="badge blue">Reservierung</span><span v-else class="badge">dynamisch</span></td>
            <td class="actions" v-if="can.edit()">
              <button v-if="!l.reserved" class="btn plain" @click="openConv(l)">Als Host übernehmen</button>
              <button class="btn plain icon" title="Lease freigeben" @click="release(l)"><Icon name="trash" /></button></td>
          </tr>
          <tr v-if="!list.length && !loading"><td colspan="8" class="empty"><Icon name="bolt" /><div>Keine Leases</div></td></tr>
        </tbody>
      </table>
    </div>
  </div>
  <Sheet v-if="conv" title="Lease als Host übernehmen" :error="err" :busy="busy" ok-label="Host anlegen" @close="conv = null" @ok="convert">
    <div class="stack">
      <div class="hint">Legt einen Host mit fester DHCP-Reservierung für <span class="mono">{{ conv.lease.mac || conv.lease.duid }}</span> an.</div>
      <div class="grid2">
        <label class="field"><span>Hostname</span><input class="input" v-model="conv.name" autofocus></label>
        <label class="field"><span>Zone</span><select class="input" v-model="conv.zone_id"><option :value="null">– keine –</option>
          <option v-for="z in zones.filter(z => z.type === 'primary' && !z.reverse)" :key="z.id" :value="z.id">{{ z.name }}</option></select></label>
      </div>
      <div class="segmented">
        <button type="button" :class="{ on: !conv.keep_ip }" @click="conv.keep_ip = false">Feste Adresse außerhalb des Pools</button>
        <button type="button" :class="{ on: conv.keep_ip }" @click="conv.keep_ip = true">Aktuelle Adresse {{ conv.lease.ip }} behalten</button>
      </div>
      <label class="field"><span>Beschreibung</span><input class="input" v-model="conv.description"></label>
    </div>
  </Sheet>
</template>
