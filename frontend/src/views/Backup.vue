<script setup>
import { ref, onMounted } from 'vue'
import Icon from '../components/Icon.vue'
import Confirm from '../components/Confirm.vue'
import { get, post, del, api, toast, fmtDate, fmtBytes } from '../api.js'
const backups = ref([]), busy = ref(false), restore = ref(null), importRes = ref(null)
async function load() { backups.value = await get('/backups') }
onMounted(load)
async function create() {
  busy.value = true
  try { const r = await post('/backups'); toast('Backup erstellt', r.name); load() } catch (e) { toast('Fehler', e.message, 'error') } finally { busy.value = false }
}
async function remove(b) { try { await del(`/backups/${b.name}`); load() } catch (e) { toast('Fehler', e.message, 'error') } }
async function doRestore() {
  busy.value = true
  try {
    if (restore.value.file) { const f = new FormData(); f.append('file', restore.value.file); await api('/backups/upload', { method: 'POST', form: f }) }
    else await post(`/backups/${restore.value.name}/restore`)
    toast('Wiederhergestellt', 'Die Konfiguration wird neu ausgerollt'); restore.value = null; setTimeout(() => location.reload(), 1500)
  } catch (e) { toast('Fehler', e.message, 'error') } finally { busy.value = false }
}
function pickRestore(e) { const f = e.target.files[0]; if (f) restore.value = { file: f, name: f.name }; e.target.value = '' }
async function importCsv(kind, e) {
  const file = e.target.files[0]; e.target.value = ''
  if (!file) return
  const f = new FormData(); f.append('file', file)
  try { importRes.value = { kind, ...(await api(`/import/csv/${kind}`, { method: 'POST', form: f })) } } catch (err) { toast('Import fehlgeschlagen', err.message, 'error') }
}
</script>
<template>
  <div class="toolbar">
    <div><div class="title">Backup &amp; Export</div><div class="subtitle">Sicherung der IPAM-Datenbank</div></div>
    <span class="grow" />
    <label class="btn"><Icon name="upload" /> Sicherung einspielen…<input type="file" accept=".gz,.db" hidden @change="pickRestore"></label>
    <button class="btn primary" :disabled="busy" @click="create"><Icon name="archive" /> Jetzt sichern</button>
  </div>
  <div class="content">
    <div class="table-wrap">
      <table class="list">
        <thead><tr><th>Datei</th><th>Art</th><th>Erstellt</th><th>Größe</th><th /></tr></thead>
        <tbody>
          <tr v-for="b in backups" :key="b.name"><td class="mono small">{{ b.name }}</td><td><span class="badge" :class="b.kind === 'manuell' ? 'blue' : ''">{{ b.kind }}</span></td>
            <td class="small">{{ fmtDate(b.created) }}</td><td class="small">{{ fmtBytes(b.size) }}</td>
            <td class="actions"><a class="btn plain" :href="'/api/backups/' + b.name">Laden</a><button class="btn plain" @click="restore = b">Wiederherstellen</button>
              <button class="btn plain icon" @click="remove(b)"><Icon name="trash" /></button></td></tr>
          <tr v-if="!backups.length"><td colspan="5" class="empty">Noch keine Backups</td></tr>
        </tbody>
      </table>
    </div>
    <p class="hint" style="margin-top:8px">Automatische Backups werden täglich unter /var/lib/ipam/backups abgelegt. Die Dienstkonfigurationen (BIND, Kea, dnsdist) werden vollständig aus der Datenbank erzeugt und müssen nicht separat gesichert werden.</p>

    <div class="grid2" style="margin-top:10px;align-items:start">
      <div>
        <h2>Export</h2>
        <div class="group">
          <div class="group-row"><div class="label">Vollständiger Export<small>alle Objekte als JSON</small></div><a class="btn" href="/api/export/json"><Icon name="download" /> JSON</a></div>
          <div class="group-row"><div class="label">Netze</div><a class="btn" href="/api/export/csv/networks"><Icon name="download" /> CSV</a></div>
          <div class="group-row"><div class="label">Hosts</div><a class="btn" href="/api/export/csv/hosts"><Icon name="download" /> CSV</a></div>
          <div class="group-row"><div class="label">VLANs</div><a class="btn" href="/api/export/csv/vlans"><Icon name="download" /> CSV</a></div>
        </div>
      </div>
      <div>
        <h2>CSV-Import</h2>
        <div class="group">
          <div class="group-row"><div class="label">VLANs<small class="mono">vid;name;description;status</small></div><label class="btn"><Icon name="upload" /> Datei…<input type="file" accept=".csv" hidden @change="importCsv('vlans', $event)"></label></div>
          <div class="group-row"><div class="label">Netze<small class="mono">cidr;name;description;location;vlan;gateway;zone;dhcp_enabled;ddns_enabled</small></div><label class="btn"><Icon name="upload" /> Datei…<input type="file" accept=".csv" hidden @change="importCsv('networks', $event)"></label></div>
          <div class="group-row"><div class="label">Hosts<small class="mono">fqdn;ip;mac;duid;dhcp;aliases;description</small></div><label class="btn"><Icon name="upload" /> Datei…<input type="file" accept=".csv" hidden @change="importCsv('hosts', $event)"></label></div>
        </div>
        <div v-if="importRes" class="card" style="margin-top:10px"><b>{{ importRes.imported }} Einträge importiert</b>
          <pre v-if="importRes.errors.length" class="mono small" style="color:var(--red);white-space:pre-wrap;margin:6px 0 0">{{ importRes.errors.join('\n') }}</pre></div>
      </div>
    </div>
  </div>
  <Confirm v-if="restore" title="Sicherung wiederherstellen?" ok-label="Wiederherstellen" :busy="busy"
    :text="`Der aktuelle Datenbestand wird durch „${restore.name}“ ersetzt. Vorher wird automatisch eine Sicherung des jetzigen Stands angelegt. Danach werden BIND und Kea neu konfiguriert.`"
    @close="restore = null" @ok="doRestore" />
</template>
