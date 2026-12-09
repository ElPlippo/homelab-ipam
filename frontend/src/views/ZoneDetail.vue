<script setup>
import { ref, onMounted, computed, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import Icon from '../components/Icon.vue'
import Sheet from '../components/Sheet.vue'
import Confirm from '../components/Confirm.vue'
import ZoneSheet from '../components/ZoneSheet.vue'
import HostSheet from '../components/HostSheet.vue'
import { get, post, put, del, api, toast, can } from '../api.js'

const route = useRoute(), router = useRouter()
const zone = ref(null), recs = ref([]), q = ref(''), type = ref(''), loading = ref(true)
const editZone = ref(false), delZone = ref(false), delErr = ref('')
const rec = ref(null), err = ref(''), busy = ref(false), hostSheet = ref(null)
const TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'PTR', 'NS', 'CAA', 'SSHFP', 'TLSA', 'HTTPS', 'SVCB', 'NAPTR', 'DNAME']
const HINT = { A: '192.168.1.10', AAAA: 'fd00::10', CNAME: 'ziel.beispiel.de. oder ziel', MX: '10 mail', TXT: '"v=spf1 -all"', SRV: '0 5 5060 sip',
  PTR: 'host.beispiel.de.', NS: 'ns1.beispiel.de.', CAA: '0 issue "letsencrypt.org"', HTTPS: '1 . alpn="h2,h3"' }

async function load() {
  loading.value = true
  try {
    zone.value = await get(`/dns/zones/${route.params.id}`)
    recs.value = await get(`/dns/zones/${route.params.id}/records`)
  } finally { loading.value = false }
}
onMounted(load)
const reloadSoon = () => setTimeout(load, 1500)
watch(() => route.params.id, (v) => v && load())
const list = computed(() => recs.value.filter(r => (!type.value || r.type === type.value) &&
  (!q.value || (r.name + ' ' + r.value).toLowerCase().includes(q.value.toLowerCase()))))
const types = computed(() => [...new Set(recs.value.map(r => r.type))].sort())
const srcBadge = { manuell: 'blue', host: 'teal', system: '', dynamisch: 'green', extern: 'orange' }
const srcLabel = { manuell: 'Manuell', host: 'Host', system: 'System', dynamisch: 'DDNS', extern: 'Unbekannt' }

async function click(r) {
  if (!can.edit()) return
  if (r.source === 'manuell' && r.record_id) { rec.value = await get(`/dns/records/${r.record_id}`); err.value = '' }
  else if (r.source === 'host' && r.host_id) hostSheet.value = await get(`/hosts/${r.host_id}`)
}
async function saveRec() {
  err.value = ''; busy.value = true
  const b = { zone_id: zone.value.id, name: rec.value.name, type: rec.value.type, ttl: rec.value.ttl || null, value: rec.value.value, comment: rec.value.comment || '' }
  try {
    rec.value.id ? await put(`/dns/records/${rec.value.id}`, b) : await post('/dns/records', b)
    toast('Record gespeichert', `${b.name} ${b.type} ${b.value}`); rec.value = null
    setTimeout(load, 1500)
  } catch (e) { err.value = e.message } finally { busy.value = false }
}
async function delRec() {
  try { await del(`/dns/records/${rec.value.id}`); rec.value = null; setTimeout(load, 1500) } catch (e) { err.value = e.message }
}
async function delDynamic(r) {
  try { await api(`/dns/zones/${zone.value.id}/dynamic?name=${encodeURIComponent(r.fqdn)}&rtype=${r.type}`, { method: 'DELETE' }); toast('Eintrag entfernt', r.fqdn); load() }
  catch (e) { toast('Fehler', e.message, 'error') }
}
async function removeZone() {
  try { await del(`/dns/zones/${zone.value.id}`); toast('Zone gelöscht', zone.value.name); router.push('/dns/zones') } catch (e) { delErr.value = e.message }
}
</script>
<template>
  <div class="toolbar">
    <button class="btn plain icon" @click="router.push('/dns/zones')"><Icon name="chevron" style="transform:rotate(180deg)" /></button>
    <div><div class="title mono">{{ zone?.name }}</div><div class="subtitle">{{ zone?.reverse ? 'Reverse-Zone' : 'Forward-Zone' }} · Serial {{ zone?.soa?.serial ?? '–' }}</div></div>
    <span class="grow" />
    <div class="search" style="width:200px"><Icon name="search" /><input class="input" v-model="q" placeholder="Filtern"></div>
    <select class="input" v-model="type" style="width:100px"><option value="">Alle Typen</option><option v-for="t in types" :key="t">{{ t }}</option></select>
    <button class="btn icon" @click="load" title="Aktualisieren"><Icon name="refresh" /></button>
    <template v-if="can.edit()">
      <button class="btn" @click="editZone = true"><Icon name="gear" /> Zone</button>
      <button class="btn danger icon" @click="delZone = true"><Icon name="trash" /></button>
      <button class="btn primary" @click="rec = { name: '', type: 'A', ttl: null, value: '', comment: '' }; err = ''"><Icon name="plus" /> Record</button>
    </template>
  </div>
  <div class="content">
    <div class="table-wrap">
      <table class="list">
        <thead><tr><th>Name</th><th>Typ</th><th>TTL</th><th>Wert</th><th>Quelle</th><th /></tr></thead>
        <tbody>
          <tr v-for="(r, i) in list" :key="i" class="click" @click="click(r)">
            <td class="mono"><b>{{ r.name }}</b></td><td><span class="badge">{{ r.type }}</span></td><td class="muted">{{ r.ttl }}</td>
            <td class="mono" style="max-width:460px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" :title="r.value">{{ r.value }}</td>
            <td><span class="badge" :class="srcBadge[r.source]">{{ srcLabel[r.source] }}</span>
              <span v-if="!r.in_sync" class="badge orange" title="Noch nicht in BIND übernommen" style="margin-left:4px">ausstehend</span></td>
            <td class="actions"><button v-if="can.edit() && ['dynamisch', 'extern'].includes(r.source)" class="btn plain icon" title="Aus BIND entfernen" @click.stop="delDynamic(r)"><Icon name="trash" /></button></td>
          </tr>
          <tr v-if="!list.length && !loading"><td colspan="6" class="empty">Keine Records</td></tr>
        </tbody>
      </table>
    </div>
    <p class="hint" style="margin-top:10px">„Host"-Einträge stammen aus Host-Objekten, „System" sind NS/Glue-Records des IPAM, „DDNS" hat Kea für DHCP-Clients geschrieben.</p>
  </div>

  <Sheet v-if="rec" :title="rec.id ? 'Record bearbeiten' : 'Neuer Record'" :error="err" :busy="busy" @close="rec = null" @ok="saveRec">
    <div class="grid2">
      <label class="field"><span>Name</span><input class="input mono" v-model="rec.name" placeholder="@ für Zonen-Apex" autofocus></label>
      <label class="field"><span>Typ</span><select class="input" v-model="rec.type"><option v-for="t in TYPES" :key="t">{{ t }}</option></select></label>
    </div>
    <div class="hint" style="margin-top:4px">{{ rec.name && rec.name !== '@' ? rec.name + '.' : '' }}{{ zone.name }}</div>
    <label class="field" style="margin-top:10px"><span>Wert</span><input class="input mono" v-model="rec.value" :placeholder="HINT[rec.type] || ''"></label>
    <div class="grid2" style="margin-top:10px">
      <label class="field"><span>TTL</span><input class="input" type="number" v-model.number="rec.ttl" :placeholder="String(zone.ttl)"></label>
      <label class="field"><span>Kommentar</span><input class="input" v-model="rec.comment"></label>
    </div>
    <template #left><button v-if="rec.id" type="button" class="btn danger" @click="delRec"><Icon name="trash" /> Löschen</button></template>
  </Sheet>
  <ZoneSheet v-if="editZone" :zone="zone" @close="editZone = false" @saved="editZone = false; load()" />
  <HostSheet v-if="hostSheet" :host="hostSheet" @close="hostSheet = null" @saved="hostSheet = null; reloadSoon()" />
  <Confirm v-if="delZone" title="Zone löschen?" :error="delErr" :text="`Die Zone ${zone.name} wird mit allen manuellen Records aus BIND entfernt.`" @close="delZone = false; delErr = ''" @ok="removeZone" />
</template>
