<script setup>
import { ref, computed, onMounted, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import Icon from '../components/Icon.vue'
import Sheet from '../components/Sheet.vue'
import { get, post, del, api, toast, can, lines } from '../api.js'

const route = useRoute(), router = useRouter()
const ca = ref(undefined), certs = ref([]), q = ref(''), filter = ref('active'), loading = ref(true)
const form = ref(null), detail = ref(null), err = ref(''), busy = ref(false), csrInfo = ref(null)
const revoke = ref(null), p12 = ref(null), view = ref(null), viewText = ref(null)
const KEY_TYPES = { ec256: 'EC P-256', ec384: 'EC P-384', rsa2048: 'RSA 2048', rsa3072: 'RSA 3072', rsa4096: 'RSA 4096' }
const PROFILES = { server: 'Server', client: 'Client', both: 'Server + Client' }
const STATUS = { valid: ['gültig', 'green'], expiring: ['läuft bald ab', 'orange'], expired: ['abgelaufen', ''], revoked: ['widerrufen', 'red'] }
const REASONS = { unspecified: 'Ohne Angabe', superseded: 'Ersetzt', key_compromise: 'Schlüssel kompromittiert', cessation_of_operation: 'Außer Betrieb', affiliation_changed: 'Zugehörigkeit geändert' }

async function load() {
  try {
    const [c, l] = await Promise.all([get('/pki/ca'), get('/pki/certs')])
    ca.value = c.ca; certs.value = l
  } finally { loading.value = false }
}
onMounted(async () => { await load(); fromQuery() })
watch(() => route.query.host, fromQuery)
async function fromQuery() {
  if (!route.query.host || !ca.value || !can.edit()) return
  try {
    const p = await get(`/pki/host-prefill/${route.query.host}`)
    openNew('key', p)
  } catch (e) { toast('Fehler', e.message, 'error') }
  router.replace({ query: {} })
}

const counts = computed(() => ({
  active: certs.value.filter(c => c.status === 'valid' || c.status === 'expiring').length,
  expiring: certs.value.filter(c => c.status === 'expiring').length,
  all: certs.value.length,
}))
const list = computed(() => {
  const s = q.value.toLowerCase()
  return certs.value.filter(c => {
    if (filter.value === 'active' && !(c.status === 'valid' || c.status === 'expiring')) return false
    if (filter.value === 'expiring' && c.status !== 'expiring') return false
    if (!s) return true
    return [c.common_name, ...c.dns_names, ...c.ip_addresses, c.description, c.serial, c.host || ''].join(' ').toLowerCase().includes(s)
  })
})

// ---------------- Neu
function openNew(mode, pre = {}) {
  err.value = ''; csrInfo.value = null
  form.value = { mode, common_name: pre.common_name || '', names: [...(pre.dns_names || []), ...(pre.ip_addresses || [])].join('\n'),
    profile: 'server', key_type: 'ec256', days: ca.value?.default_days || 365, csr: '', description: pre.description || '', host_id: pre.host_id || null }
}
async function parseCsr() {
  csrInfo.value = null; err.value = ''
  if (!form.value.csr.trim()) return
  try {
    const r = await post('/pki/csr/parse', { csr: form.value.csr })
    csrInfo.value = r
    if (!form.value.common_name) form.value.common_name = r.common_name
    if (!form.value.names.trim()) form.value.names = [...r.dns_names, ...r.ip_addresses].join('\n')
  } catch (e) { err.value = e.message }
}
function readCsr(e) {
  const f = e.target.files[0]; e.target.value = ''
  if (!f) return
  const r = new FileReader()
  r.onload = () => { form.value.csr = String(r.result); parseCsr() }
  r.readAsText(f)
}
function splitNames(text) {
  const dns = [], ips = []
  for (const n of lines(text)) (/^[0-9.]+$/.test(n) || n.includes(':') ? ips : dns).push(n)
  return { dns, ips }
}
async function create() {
  err.value = ''; busy.value = true
  const f = form.value, { dns, ips } = splitNames(f.names)
  try {
    const c = await post('/pki/certs', { mode: f.mode, common_name: f.common_name, dns_names: dns, ip_addresses: ips, profile: f.profile,
      key_type: f.key_type, days: f.days, csr: f.csr, description: f.description, host_id: f.host_id })
    form.value = null; toast('Zertifikat ausgestellt', c.common_name); await load(); openDetail(c)
  } catch (e) { err.value = e.message } finally { busy.value = false }
}
const longWarn = computed(() => form.value && form.value.profile !== 'client' && form.value.days > 825)

// ---------------- Details / Aktionen
async function openDetail(c) { err.value = ''; detail.value = await get(`/pki/certs/${c.id}`) }
async function renew() {
  busy.value = true
  try { const c = await post(`/pki/certs/${detail.value.id}/renew`); toast('Zertifikat erneuert', 'Das alte Zertifikat bleibt bis zum Ablauf gültig'); await load(); openDetail(c) }
  catch (e) { err.value = e.message } finally { busy.value = false }
}
async function doRevoke() {
  busy.value = true
  try { await post(`/pki/certs/${revoke.value.id}/revoke`, { reason: revoke.value.reason }); toast('Zertifikat widerrufen', 'Die Sperrliste wurde aktualisiert'); revoke.value = null; await load(); if (detail.value) openDetail(detail.value) }
  catch (e) { err.value = e.message } finally { busy.value = false }
}
async function remove() {
  busy.value = true
  try { await del(`/pki/certs/${detail.value.id}`); detail.value = null; toast('Gelöscht'); load() }
  catch (e) { err.value = e.message } finally { busy.value = false }
}
async function downloadP12() {
  err.value = ''
  if (p12.value.password.length < 4) { err.value = 'Bitte ein Passwort mit mindestens 4 Zeichen vergeben'; return }
  busy.value = true
  try {
    const r = await api(`/pki/certs/${detail.value.id}/p12`, { method: 'POST', body: { password: p12.value.password, legacy: p12.value.legacy }, raw: true })
    if (!r.ok) { const d = await r.json().catch(() => ({})); throw new Error(d.detail || 'Fehler') }
    const blob = await r.blob(), a = document.createElement('a')
    a.href = URL.createObjectURL(blob); a.download = (r.headers.get('content-disposition') || '').match(/filename="(.+)"/)?.[1] || 'zertifikat.p12'
    a.click(); URL.revokeObjectURL(a.href); p12.value = null
  } catch (e) { err.value = e.message } finally { busy.value = false }
}
// PEM-Anzeige: Text laden und in einem Fenster zum Kopieren/Herunterladen zeigen
const VIEWS = { crt: 'Zertifikat', chain: 'Zertifikat + CA', key: 'Privater Schlüssel' }
async function openView(fmt) {
  err.value = ''
  view.value = { fmt, title: `${VIEWS[fmt]} – ${detail.value.common_name}`, text: '' }
  try {
    const r = await api(`/pki/certs/${detail.value.id}/download?fmt=${fmt}`, { raw: true })
    if (!r.ok) { const d = await r.json().catch(() => ({})); throw new Error(d.detail || 'Fehler beim Laden') }
    view.value.text = await r.text()
  } catch (e) { err.value = e.message }
}
async function copyView() {
  const t = view.value.text
  try { await navigator.clipboard.writeText(t) }
  catch { viewText.value?.select(); document.execCommand('copy') }   // Fallback ohne Clipboard-API
  toast(`${VIEWS[view.value.fmt]} kopiert`)
}
function downloadView() {
  const a = document.createElement('a')
  a.href = dl(view.value.fmt); a.click()
}
const fmtDay = v => v ? new Date(v).toLocaleDateString('de-DE', { dateStyle: 'medium' }) : '–'
const left = c => c.status === 'revoked' ? '' : c.days_left < 0 ? '' : c.days_left === 0 ? 'heute' : `${c.days_left} Tage`
const dl = (fmt) => `/api/pki/certs/${detail.value.id}/download?fmt=${fmt}`
</script>
<template>
  <div class="toolbar">
    <div><div class="title">Zertifikate</div><div class="subtitle">{{ ca ? `Ausgestellt von „${ca.name}“` : 'Ausstellen, erneuern und widerrufen' }}</div></div>
    <span class="grow" />
    <template v-if="ca">
      <div class="search" style="width:240px"><Icon name="search" /><input class="input" v-model="q" placeholder="Name, IP, Seriennummer"></div>
      <template v-if="can.edit()">
        <button class="btn" @click="openNew('csr')"><Icon name="upload" /> CSR signieren…</button>
        <button class="btn primary" @click="openNew('key')"><Icon name="plus" /> Neues Zertifikat</button>
      </template>
    </template>
  </div>
  <div class="content">
    <div v-if="ca === null" class="empty"><Icon name="lock" /><div class="t">Noch keine Zertifizierungsstelle</div>
      <div class="small" style="margin:6px 0 14px">Bevor Zertifikate ausgestellt werden können, muss die Root-CA eingerichtet werden.</div>
      <router-link to="/pki/ca" class="btn primary">Zertifizierungsstelle einrichten</router-link></div>

    <template v-else-if="ca">
      <div class="segmented" style="margin-bottom:12px">
        <button :class="{ on: filter === 'active' }" @click="filter = 'active'">Gültig <span class="n">{{ counts.active }}</span></button>
        <button :class="{ on: filter === 'expiring' }" @click="filter = 'expiring'">Läuft bald ab <span class="n">{{ counts.expiring }}</span></button>
        <button :class="{ on: filter === 'all' }" @click="filter = 'all'">Alle <span class="n">{{ counts.all }}</span></button>
      </div>
      <div class="table-wrap">
        <table class="list">
          <thead><tr><th>Name</th><th>Weitere Namen</th><th>Typ</th><th>Gültig bis</th><th>Status</th><th>Host</th></tr></thead>
          <tbody>
            <tr v-for="c in list" :key="c.id" class="click" :class="{ dim: c.status === 'revoked' || c.status === 'expired' }" @click="openDetail(c)">
              <td><b>{{ c.common_name }}</b><div v-if="c.description" class="faint small ellipsis">{{ c.description }}</div></td>
              <td class="mono small muted names">{{ [...c.dns_names.filter(n => n !== c.common_name), ...c.ip_addresses.filter(n => n !== c.common_name)].join(', ') }}</td>
              <td class="small">{{ PROFILES[c.profile] }}<span class="faint"> · {{ c.source === 'csr' ? 'CSR' : c.key_type_label }}</span></td>
              <td class="small nowrap">{{ fmtDay(c.not_after) }} <span class="faint">{{ left(c) }}</span></td>
              <td><span class="badge" :class="STATUS[c.status][1]">{{ STATUS[c.status][0] }}</span></td>
              <td class="small muted">{{ c.host || '' }}</td>
            </tr>
            <tr v-if="!list.length && !loading"><td colspan="6" class="empty"><Icon name="lock" />
              <div>{{ certs.length ? 'Keine passenden Zertifikate.' : 'Noch keine Zertifikate ausgestellt.' }}</div>
              <div v-if="!certs.length" class="small">Neue Zertifikate lassen sich hier, über einen CSR oder direkt bei einem Host erstellen.</div></td></tr>
          </tbody>
        </table>
      </div>
    </template>
  </div>

  <!-- Neues Zertifikat -->
  <Sheet v-if="form" wide :title="form.mode === 'csr' ? 'CSR signieren' : 'Neues Zertifikat'" ok-label="Ausstellen" :error="err" :busy="busy" @close="form = null" @ok="create">
    <div class="segmented" style="margin-bottom:16px">
      <button type="button" :class="{ on: form.mode === 'key' }" @click="form.mode = 'key'">Schlüssel erzeugen</button>
      <button type="button" :class="{ on: form.mode === 'csr' }" @click="form.mode = 'csr'">CSR signieren</button>
    </div>
    <div v-if="form.mode === 'csr'" style="margin-bottom:16px">
      <div class="field-head"><b>Zertifikatsanforderung (CSR)</b><span class="hint">PEM</span><span class="grow" />
        <label class="btn plain"><Icon name="upload" /> Datei…<input type="file" accept=".csr,.req,.pem,.txt" hidden @change="readCsr"></label></div>
      <textarea class="input mono pem" v-model="form.csr" spellcheck="false" placeholder="-----BEGIN CERTIFICATE REQUEST-----" @blur="parseCsr" />
      <p v-if="csrInfo" class="hint" style="margin-top:6px">CSR gültig · {{ csrInfo.subject || 'ohne Subject' }} · {{ csrInfo.key_type_label }}. Der private Schlüssel bleibt auf dem Gerät.</p>
    </div>
    <div class="grid2">
      <label class="field"><span>Name (Common Name)</span><input class="input mono" v-model="form.common_name" placeholder="z. B. nas.example.lan"></label>
      <label class="field"><span>Verwendung</span>
        <select class="input" v-model="form.profile"><option value="server">Server (TLS)</option><option value="client">Client-Authentifizierung</option><option value="both">Server + Client</option></select></label>
      <label class="field" style="grid-row: span 2"><span>Weitere Namen <span class="faint">(DNS-Namen und IP-Adressen, je Zeile)</span></span>
        <textarea class="input mono" v-model="form.names" rows="5" spellcheck="false" placeholder="nas.example.lan&#10;*.nas.example.lan&#10;192.168.1.20" />
        <small class="hint">Der Common Name wird bei Server-Zertifikaten automatisch ergänzt.{{ form.mode === 'csr' ? ' Leer = Namen aus dem CSR.' : '' }}</small></label>
      <label v-if="form.mode === 'key'" class="field"><span>Schlüssel</span>
        <select class="input" v-model="form.key_type"><option v-for="(l, k) in KEY_TYPES" :key="k" :value="k">{{ l }}{{ k === 'ec256' ? ' (empfohlen)' : k === 'rsa2048' ? ' (maximal kompatibel)' : '' }}</option></select></label>
      <label class="field"><span>Laufzeit (Tage)</span><input class="input" type="number" min="1" max="3650" v-model.number="form.days">
        <small v-if="longWarn" class="hint" style="color:var(--orange)">Apple-Geräte lehnen Server-Zertifikate mit mehr als 825 Tagen ab.</small></label>
    </div>
    <label class="field" style="margin-top:12px"><span>Beschreibung</span><input class="input" v-model="form.description" placeholder="optional"></label>
    <p v-if="form.host_id" class="hint" style="margin-top:8px">Wird dem Host zugeordnet; Namen und Adressen wurden aus dem Host übernommen.</p>
  </Sheet>

  <!-- Details -->
  <Sheet v-if="detail" wide :title="detail.common_name" hide-ok cancel-label="Schließen" :error="err" @close="detail = null">
    <div class="group">
      <div class="group-row"><div class="label">Status</div><span class="badge" :class="STATUS[detail.status][1]">{{ STATUS[detail.status][0] }}</span>
        <span v-if="detail.revoked_at" class="small muted">am {{ fmtDay(detail.revoked_at) }} ({{ REASONS[detail.revoke_reason] || detail.revoke_reason }})</span></div>
      <div class="group-row"><div class="label">Namen</div><div class="names"><span v-for="n in [...detail.dns_names, ...detail.ip_addresses]" :key="n" class="badge mono">{{ n }}</span>
        <span v-if="!detail.dns_names.length && !detail.ip_addresses.length" class="small muted">nur Common Name</span></div></div>
      <div class="group-row"><div class="label">Gültig</div><span class="small">{{ fmtDay(detail.not_before) }} – {{ fmtDay(detail.not_after) }}</span></div>
      <div class="group-row"><div class="label">Verwendung</div><span class="small">{{ PROFILES[detail.profile] }}</span></div>
      <div class="group-row"><div class="label">Schlüssel</div><span class="small">{{ detail.key_type_label }} · {{ detail.has_key ? 'im IPAM erzeugt' : 'aus CSR, privater Schlüssel nicht im IPAM' }}</span></div>
      <div v-if="detail.host" class="group-row"><div class="label">Host</div><span class="small">{{ detail.host }}</span></div>
      <div class="group-row"><div class="label">Seriennummer</div><span class="mono small val">{{ detail.serial }}</span></div>
      <div class="group-row"><div class="label">SHA-256</div><span class="mono val fp">{{ detail.fingerprint }}</span></div>
      <div class="group-row"><div class="label">Erstellt</div><span class="small muted">{{ fmtDay(detail.created_at) }} von {{ detail.created_by || '–' }}{{ detail.renewed_from ? ' · Erneuerung' : '' }}</span></div>
      <div v-if="detail.description" class="group-row"><div class="label">Beschreibung</div><span class="small val">{{ detail.description }}</span></div>
    </div>

    <template v-if="can.edit()">
      <h3 class="sub">PEM anzeigen</h3>
      <div class="dl">
        <button type="button" class="btn" @click="openView('crt')"><Icon name="doc" /> Zertifikat</button>
        <button type="button" class="btn" @click="openView('chain')"><Icon name="doc" /> Zertifikat + CA</button>
        <button v-if="detail.has_key" type="button" class="btn" @click="openView('key')"><Icon name="key" /> Privater Schlüssel</button>
      </div>
      <template v-if="detail.has_key">
        <h3 class="sub">Download</h3>
        <div class="dl">
          <a class="btn" :href="dl('bundle')"><Icon name="download" /> Alles in einer PEM</a>
          <button type="button" class="btn" @click="p12 = { password: '', legacy: false }; err = ''"><Icon name="download" /> PKCS#12 (.p12)…</button>
        </div>
      </template>
      <p class="hint" style="margin-top:6px">Die meisten Server (nginx, Apache, Proxmox, Home Assistant) erwarten „Zertifikat + CA“ und den privaten Schlüssel. Windows und macOS nehmen am einfachsten PKCS#12.</p>
    </template>

    <template #left>
      <template v-if="can.edit() && detail.status !== 'revoked'">
        <button type="button" class="btn" :disabled="busy" @click="renew"><Icon name="refresh" /> Erneuern</button>
        <button type="button" class="btn danger" @click="revoke = { id: detail.id, reason: 'superseded' }; err = ''">Widerrufen…</button>
      </template>
      <button v-if="can.admin() && detail.days_left < 0" type="button" class="btn danger" :disabled="busy" @click="remove"><Icon name="trash" /> Löschen</button>
    </template>
  </Sheet>

  <Sheet v-if="view" wide :title="view.title" ok-label="Herunterladen" hide-cancel :error="err" @close="view = null" @ok="downloadView">
    <p v-if="view.fmt === 'key'" class="key-warn small">Privater Schlüssel: nur auf dem Zielgerät verwenden und nicht weitergeben.</p>
    <textarea ref="viewText" class="input mono pem-view" :value="view.text" readonly spellcheck="false" @focus="$event.target.select()" />
    <template #left>
      <button type="button" class="btn" @click="view = null">Schließen</button>
    </template>
    <template #actions>
      <button type="button" class="btn" :disabled="!view.text" @click="copyView">Kopieren</button>
    </template>
  </Sheet>

  <Sheet v-if="revoke" title="Zertifikat widerrufen?" ok-label="Widerrufen" danger :error="err" :busy="busy" @close="revoke = null" @ok="doRevoke">
    <p class="muted" style="margin-top:0">Das Zertifikat wird in die Sperrliste aufgenommen. Clients, die die Sperrliste prüfen, lehnen es danach ab. Das lässt sich nicht rückgängig machen.</p>
    <label class="field"><span>Grund</span><select class="input" v-model="revoke.reason"><option v-for="(l, k) in REASONS" :key="k" :value="k">{{ l }}</option></select></label>
  </Sheet>

  <Sheet v-if="p12" title="PKCS#12 herunterladen" ok-label="Herunterladen" :error="err" :busy="busy" @close="p12 = null" @ok="downloadP12">
    <p class="muted" style="margin-top:0">Die Datei enthält Zertifikat, privaten Schlüssel und Root-CA und wird mit diesem Passwort geschützt.</p>
    <label class="field"><span>Passwort</span><input class="input" type="password" v-model="p12.password" autocomplete="new-password" autofocus></label>
    <label class="check" style="margin-top:12px"><input type="checkbox" v-model="p12.legacy"> Kompatibilitätsmodus (3DES) für ältere Windows-, macOS- und Android-Versionen</label>
  </Sheet>
</template>
<style scoped>
.names { max-width: 360px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ellipsis { max-width: 320px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.nowrap { white-space: nowrap; }
.field-head { display: flex; align-items: center; gap: 8px; margin-bottom: 6px; }
.pem { width: 100%; min-height: 120px; height: 120px; font-size: 11px; line-height: 15px; white-space: pre; }
.group .names { display: flex; flex-wrap: wrap; gap: 6px; justify-content: flex-end; max-width: 70%; white-space: normal; }
.val { text-align: right; overflow-wrap: anywhere; max-width: 65%; }
.fp { font-size: 11px; }
.pem-view { width: 100%; height: 360px; font-size: 11.5px; line-height: 16px; white-space: pre; resize: vertical; }
.key-warn { margin: 0 0 8px; color: var(--orange); }
h3.sub { font-size: 13px; font-weight: 500; margin: 20px 0 8px; }
.dl { display: flex; flex-wrap: wrap; gap: 8px; }
</style>
