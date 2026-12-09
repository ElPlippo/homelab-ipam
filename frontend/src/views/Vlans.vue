<script setup>
import { ref, onMounted, computed } from 'vue'
import Icon from '../components/Icon.vue'
import Sheet from '../components/Sheet.vue'
import { get, post, put, del, toast, can } from '../api.js'

const vlans = ref([]), q = ref(''), edit = ref(null), err = ref(''), busy = ref(false), confirmDel = ref(false)
async function load() { vlans.value = await get('/vlans') }
onMounted(load)
const list = computed(() => {
  const s = q.value.toLowerCase()
  return s ? vlans.value.filter(v => (v.vid + ' ' + v.name + ' ' + v.description).toLowerCase().includes(s)) : vlans.value
})
function nextVid() { let i = 10; const used = new Set(vlans.value.map(v => v.vid)); while (used.has(i)) i += 10; return i }
async function save() {
  err.value = ''; busy.value = true
  const b = { vid: +edit.value.vid, name: edit.value.name, description: edit.value.description || '', status: edit.value.status }
  try {
    edit.value.id ? await put(`/vlans/${edit.value.id}`, b) : await post('/vlans', b)
    toast('VLAN gespeichert', `${b.vid} – ${b.name}`); edit.value = null; load()
  } catch (e) { err.value = e.message } finally { busy.value = false }
}
async function remove() {
  try { await del(`/vlans/${edit.value.id}`); toast('VLAN gelöscht'); edit.value = null; confirmDel.value = false; load() } catch (e) { err.value = e.message }
}
const statusBadge = { aktiv: 'green', reserviert: 'orange', veraltet: '' }
</script>
<template>
  <div class="toolbar">
    <div><div class="title">VLANs</div><div class="subtitle">{{ vlans.length }} VLANs in der Datenbank</div></div>
    <span class="grow" />
    <div class="search" style="width:220px"><Icon name="search" /><input class="input" v-model="q" placeholder="Suchen"></div>
    <a class="btn" href="/api/export/csv/vlans"><Icon name="download" /> CSV</a>
    <button v-if="can.edit()" class="btn primary" @click="edit = { vid: nextVid(), name: '', description: '', status: 'aktiv' }; err = ''"><Icon name="plus" /> Neues VLAN</button>
  </div>
  <div class="content">
    <div class="table-wrap">
      <table class="list">
        <thead><tr><th style="width:80px">ID</th><th>Name</th><th>Status</th><th>Netze</th><th>Beschreibung</th></tr></thead>
        <tbody>
          <tr v-for="v in list" :key="v.id" class="click" @click="can.edit() && (edit = { ...v }, err = '', confirmDel = false)">
            <td class="mono"><b>{{ v.vid }}</b></td><td>{{ v.name }}</td>
            <td><span class="badge" :class="statusBadge[v.status]">{{ v.status }}</span></td>
            <td><router-link v-for="n in v.networks" :key="n.id" :to="'/ipam/network/' + n.id" class="mono" style="margin-right:10px" @click.stop>{{ n.cidr }}</router-link>
              <span v-if="!v.networks.length" class="faint">–</span></td>
            <td class="muted">{{ v.description }}</td>
          </tr>
          <tr v-if="!list.length"><td colspan="5" class="empty"><Icon name="tag" /><div>Noch keine VLANs angelegt.</div></td></tr>
        </tbody>
      </table>
    </div>
    <p class="hint" style="margin-top:10px">Die Zuordnung zu Netzen erfolgt in den Netzeinstellungen. Ein VLAN kann mehreren Netzen zugeordnet werden (z.B. IPv4 und IPv6).</p>
  </div>
  <Sheet v-if="edit" :title="edit.id ? `VLAN ${edit.vid} bearbeiten` : 'Neues VLAN'" :error="err" :busy="busy" @close="edit = null" @ok="save">
    <div class="grid2">
      <label class="field"><span>VLAN-ID (1–4094)</span><input class="input mono" type="number" min="1" max="4094" v-model="edit.vid"></label>
      <label class="field"><span>Status</span><select class="input" v-model="edit.status"><option>aktiv</option><option>reserviert</option><option>veraltet</option></select></label>
    </div>
    <label class="field" style="margin-top:10px"><span>Name</span><input class="input" v-model="edit.name" autofocus placeholder="z.B. IoT"></label>
    <label class="field" style="margin-top:10px"><span>Beschreibung</span><textarea class="input" v-model="edit.description" rows="2" /></label>
    <template #left>
      <button v-if="edit.id && !confirmDel" type="button" class="btn danger" @click="confirmDel = true"><Icon name="trash" /> Löschen</button>
      <button v-if="confirmDel" type="button" class="btn danger filled" @click="remove">Wirklich löschen?</button>
    </template>
  </Sheet>
</template>
