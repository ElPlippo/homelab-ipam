<script setup>
import { ref, onMounted, computed } from 'vue'
import Icon from '../components/Icon.vue'
import Sheet from '../components/Sheet.vue'
import Toggle from '../components/Toggle.vue'
import { get, put, post, del, toast, can, lines } from '../api.js'

const res = ref(null), fwds = ref([]), edit = ref(null), err = ref(''), busy = ref(false), saving = ref(false)
const look = ref({ name: 'example.org', type: 'A', result: null, busy: false })
const PRESETS = [
  { name: 'Cloudflare (DoH)', protocol: 'doh', servers: '1.1.1.1, 1.0.0.1', tls_name: 'cloudflare-dns.com', doh_path: '/dns-query' },
  { name: 'Quad9 (DoH)', protocol: 'doh', servers: '9.9.9.9, 149.112.112.112', tls_name: 'dns.quad9.net', doh_path: '/dns-query' },
  { name: 'Google (DoH)', protocol: 'doh', servers: '8.8.8.8, 8.8.4.4', tls_name: 'dns.google', doh_path: '/dns-query' },
  { name: 'Quad9 (DoT)', protocol: 'dot', servers: '9.9.9.9, 149.112.112.112', tls_name: 'dns.quad9.net' },
  { name: 'Cloudflare (DoT)', protocol: 'dot', servers: '1.1.1.1, 1.0.0.1', tls_name: 'cloudflare-dns.com' },
  { name: 'DNS4EU (DoH)', protocol: 'doh', servers: '86.54.11.1, 86.54.11.201', tls_name: 'protective.joindns4.eu', doh_path: '/dns-query' },
  { name: 'Fritzbox', protocol: 'dns', servers: '192.168.178.1', tls_name: '' },
]
async function load() {
  const [r, f] = await Promise.all([get('/dns/resolution'), get('/dns/forwarders')])
  res.value = r; fwds.value = f
}
onMounted(load)
async function saveRes() {
  saving.value = true
  try { res.value = await put('/dns/resolution', res.value); toast('Auflösung gespeichert', 'BIND wird neu konfiguriert') }
  catch (e) { toast('Fehler', e.message, 'error') } finally { saving.value = false }
}
function toggleFwd(id) {
  const a = res.value.dns_forwarders, i = a.indexOf(id)
  i >= 0 ? a.splice(i, 1) : a.push(id)
}
function openEdit(f) { edit.value = f ? { ...f, servers: f.servers.join(', ') } : { name: '', protocol: 'doh', servers: '', tls_name: '', doh_path: '/dns-query', port: null, description: '' }; err.value = '' }
async function saveFwd() {
  err.value = ''; busy.value = true
  const b = { ...edit.value, servers: lines(edit.value.servers), port: edit.value.port || null }
  try {
    edit.value.id ? await put(`/dns/forwarders/${edit.value.id}`, b) : await post('/dns/forwarders', b)
    toast('Forwarder gespeichert', b.name); edit.value = null; load()
  } catch (e) { err.value = e.message } finally { busy.value = false }
}
async function delFwd() {
  try { await del(`/dns/forwarders/${edit.value.id}`); edit.value = null; load() } catch (e) { err.value = e.message }
}
async function lookup() {
  look.value.busy = true
  try { look.value.result = await get(`/dns/lookup?name=${encodeURIComponent(look.value.name)}&type=${look.value.type}`) }
  catch (e) { look.value.result = { error: e.message } } finally { look.value.busy = false }
}
const protoBadge = { dns: '', dot: 'purple', doh: 'blue' }
</script>
<template>
  <div class="toolbar">
    <div><div class="title">Auflösung &amp; Forwarder</div><div class="subtitle">Wie externe Namen aufgelöst werden</div></div>
  </div>
  <div class="content" v-if="res">
    <div class="grid2" style="align-items:start">
      <div>
        <h2 style="margin-top:0">Externe Auflösung</h2>
        <div class="group">
          <div class="group-row">
            <div class="label">Modus<small>{{ res.dns_resolution === 'iterative' ? 'BIND fragt selbst ab den Root-Servern (kein Anbieter sieht alle Anfragen)' : 'Anfragen gehen an die ausgewählten Forwarder' }}</small></div>
            <div class="segmented"><button :class="{ on: res.dns_resolution === 'iterative' }" @click="res.dns_resolution = 'iterative'" :disabled="!can.admin()">Iterativ</button>
              <button :class="{ on: res.dns_resolution === 'forward' }" @click="res.dns_resolution = 'forward'" :disabled="!can.admin()">Forwarder</button></div>
          </div>
          <template v-if="res.dns_resolution === 'forward'">
            <label v-for="f in fwds" :key="f.id" class="group-row check"><input type="checkbox" :checked="res.dns_forwarders.includes(f.id)" @change="toggleFwd(f.id)">
              <div class="label">{{ f.name }}<small>{{ f.servers.join(', ') }}</small></div><span class="badge" :class="protoBadge[f.protocol]">{{ f.protocol.toUpperCase() }}</span></label>
            <div v-if="!fwds.length" class="group-row muted">Lege zuerst rechts einen Forwarder an.</div>
            <div class="group-row"><div class="label">Wenn Forwarder ausfallen</div>
              <select class="input" v-model="res.dns_forward_policy" style="width:220px"><option value="only">Fehler zurückgeben (only)</option><option value="first">iterativ weiter (first)</option></select></div>
          </template>
          <div class="group-row"><div class="label">DNSSEC-Validierung<small>Signaturen externer Zonen prüfen</small></div><Toggle v-model="res.dnssec_validation" :disabled="!can.admin()" /></div>
          <div class="group-row"><div class="label">Blocklisten (RPZ)<small>Werbung/Malware blockieren, siehe Blocklisten</small></div><Toggle v-model="res.rpz_enabled" :disabled="!can.admin()" /></div>
          <div class="group-row"><div class="label">Query-Logging<small>für die Statistik</small></div><Toggle v-model="res.query_logging" :disabled="!can.admin()" /></div>
        </div>
        <div class="row" style="margin-top:12px" v-if="can.admin()"><span class="grow" /><button class="btn primary" :disabled="saving" @click="saveRes">Übernehmen</button></div>

        <h2>Testabfrage</h2>
        <div class="row">
          <input class="input mono grow" v-model="look.name" @keydown.enter="lookup">
          <select class="input" v-model="look.type" style="width:90px"><option v-for="t in ['A', 'AAAA', 'MX', 'TXT', 'NS', 'SOA', 'PTR', 'CNAME', 'HTTPS', 'DS']" :key="t">{{ t }}</option></select>
          <button class="btn" :disabled="look.busy" @click="lookup"><Icon name="play" /> Abfragen</button>
        </div>
        <div v-if="look.result" class="card" style="margin-top:10px">
          <div v-if="look.result.error" class="error-box">{{ look.result.error }}</div>
          <template v-else>
            <div class="row"><span class="badge" :class="look.result.rcode === 'NOERROR' ? 'green' : 'red'">{{ look.result.rcode }}</span>
              <span v-if="look.result.ad" class="badge green">DNSSEC validiert</span><span class="muted small">{{ look.result.time_ms }} ms</span></div>
            <pre class="mono small" style="white-space:pre-wrap;margin:8px 0 0">{{ (look.result.answer.length ? look.result.answer : look.result.authority).join('\n') || '(keine Daten)' }}</pre>
          </template>
        </div>
      </div>
      <div>
        <div class="row"><h2 class="grow" style="margin-top:0">Forwarder</h2><button v-if="can.edit()" class="btn" @click="openEdit(null)"><Icon name="plus" /> Forwarder</button></div>
        <div class="table-wrap">
          <table class="list">
            <thead><tr><th>Name</th><th>Protokoll</th><th>Server</th><th>TLS-Name</th></tr></thead>
            <tbody>
              <tr v-for="f in fwds" :key="f.id" class="click" @click="can.edit() && openEdit(f)">
                <td><b>{{ f.name }}</b></td><td><span class="badge" :class="protoBadge[f.protocol]">{{ f.protocol.toUpperCase() }}</span></td>
                <td class="mono small">{{ f.servers.join(', ') }}</td><td class="mono small muted">{{ f.tls_name }}</td></tr>
              <tr v-if="!fwds.length"><td colspan="4" class="empty">Keine Forwarder</td></tr>
            </tbody>
          </table>
        </div>
        <p class="hint" style="margin-top:10px">DoT spricht BIND direkt. DoH läuft über einen lokalen dnsdist-Proxy, der nur auf 127.0.0.1 erreichbar ist. Forwarder lassen sich global oder pro Zone (DNS › Zonen › Bedingte Forwarder) verwenden.</p>
      </div>
    </div>
  </div>
  <Sheet v-if="edit" :title="edit.id ? 'Forwarder bearbeiten' : 'Neuer Forwarder'" :error="err" :busy="busy" @close="edit = null" @ok="saveFwd">
    <div class="stack">
      <div v-if="!edit.id" class="row wrap"><span class="small muted">Vorlage:</span>
        <button v-for="p in PRESETS" :key="p.name" type="button" class="btn sm" @click="Object.assign(edit, p)">{{ p.name }}</button></div>
      <label class="field"><span>Name</span><input class="input" v-model="edit.name"></label>
      <div class="segmented">
        <button type="button" :class="{ on: edit.protocol === 'dns' }" @click="edit.protocol = 'dns'">DNS (UDP/TCP)</button>
        <button type="button" :class="{ on: edit.protocol === 'dot' }" @click="edit.protocol = 'dot'">DNS over TLS</button>
        <button type="button" :class="{ on: edit.protocol === 'doh' }" @click="edit.protocol = 'doh'">DNS over HTTPS</button>
      </div>
      <label class="field"><span>Server-IPs</span><input class="input mono" v-model="edit.servers" placeholder="9.9.9.9, 149.112.112.112"></label>
      <div class="grid2" v-if="edit.protocol !== 'dns'">
        <label class="field"><span>Zertifikatsname (TLS)</span><input class="input mono" v-model="edit.tls_name" placeholder="dns.quad9.net"></label>
        <label class="field" v-if="edit.protocol === 'doh'"><span>DoH-Pfad</span><input class="input mono" v-model="edit.doh_path"></label>
      </div>
      <label class="field"><span>Port (optional)</span><input class="input" type="number" v-model.number="edit.port" :placeholder="edit.protocol === 'dns' ? '53' : edit.protocol === 'dot' ? '853' : '443'" style="width:120px"></label>
    </div>
    <template #left><button v-if="edit.id" type="button" class="btn danger" @click="delFwd"><Icon name="trash" /> Löschen</button></template>
  </Sheet>
</template>
