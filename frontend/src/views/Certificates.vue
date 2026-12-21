<script setup>
import { ref, computed, onMounted, onBeforeUnmount, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import Icon from '../components/Icon.vue'
import Sheet from '../components/Sheet.vue'
import Toggle from '../components/Toggle.vue'
import Confirm from '../components/Confirm.vue'
import { get, post, put, del, api, toast, can, lines, fmtDate } from '../api.js'

const route = useRoute(), router = useRouter()
const ca = ref(undefined), le = ref(null), leDel = ref(false), certs = ref([]), q = ref(''), filter = ref('active'), loading = ref(true)
const form = ref(null), detail = ref(null), err = ref(''), busy = ref(false), csrInfo = ref(null)
const revoke = ref(null), p12 = ref(null), view = ref(null), viewText = ref(null)
const KEY_TYPES = { ec256: 'EC P-256', ec384: 'EC P-384', rsa2048: 'RSA 2048', rsa3072: 'RSA 3072', rsa4096: 'RSA 4096' }
const PROFILES = { server: 'Server', client: 'Client', both: 'Server + Client' }
const STATUS = { valid: ['gültig', 'green'], expiring: ['läuft bald ab', 'orange'], expired: ['abgelaufen', ''], revoked: ['widerrufen', 'red'],
  pending: ['wird bestellt', 'orange'], failed: ['fehlgeschlagen', 'red'] }
const REASONS = { unspecified: 'Ohne Angabe', superseded: 'Ersetzt', key_compromise: 'Schlüssel kompromittiert', cessation_of_operation: 'Außer Betrieb', affiliation_changed: 'Zugehörigkeit geändert' }

async function load() {
  try {
    const [c, l, ls, lc] = await Promise.all([get('/pki/ca'), get('/pki/certs'), get('/pki/le/settings'), get('/pki/le/certs')])
    ca.value = c.ca; le.value = ls
    certs.value = [...lc, ...l].sort((a, b) => (b.created_at || '').localeCompare(a.created_at || ''))
  } finally { loading.value = false }
}
// Let's-Encrypt-Bestellungen laufen im Hintergrund: solange eine offen ist, Stand nachladen
const timer = setInterval(async () => {
  if (!certs.value.some(c => c.running)) return
  try {
    await load()
    const d = detail.value
    if (d?.le) { const n = await get(`/pki/le/certs/${d.id}`); if (detail.value?.le && detail.value.id === d.id) detail.value = n }
  } catch { /* naechster Versuch folgt */ }
}, 3000)
onBeforeUnmount(() => clearInterval(timer))
const base = c => c.le ? `/pki/le/certs/${c.id}` : `/pki/certs/${c.id}`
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

const isActive = c => ['valid', 'expiring', 'pending', 'failed'].includes(c.status)
const counts = computed(() => ({
  active: certs.value.filter(c => isActive(c)).length,
  expiring: certs.value.filter(c => c.status === 'expiring').length,
  all: certs.value.length,
}))
const list = computed(() => {
  const s = q.value.toLowerCase()
  return certs.value.filter(c => {
    if (filter.value === 'active' && !isActive(c)) return false
    if (filter.value === 'expiring' && c.status !== 'expiring') return false
    if (!s) return true
    return [c.common_name, ...c.dns_names, ...c.ip_addresses, c.description, c.serial, c.host || ''].join(' ').toLowerCase().includes(s)
  })
})

// ---------------- Neu
function openNew(mode, pre = {}) {
  err.value = ''; csrInfo.value = null
  form.value = { mode, common_name: pre.common_name || '', names: [...(pre.dns_names || []), ...(pre.ip_addresses || [])].join('\n'),
    profile: 'server', key_type: 'ec256', days: ca.value?.default_days || 365, csr: '', description: pre.description || '', host_id: pre.host_id || null, auto_renew: true }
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
    if (f.mode === 'le') {
      const c = await post('/pki/le/certs', { names: lines(f.names), key_type: f.key_type, description: f.description, auto_renew: f.auto_renew })
      form.value = null; toast('Bestellung gestartet', 'Das dauert meist einige Minuten'); await load(); openDetail(c); return
    }
    const c = await post('/pki/certs', { mode: f.mode, common_name: f.common_name, dns_names: dns, ip_addresses: ips, profile: f.profile,
      key_type: f.key_type, days: f.days, csr: f.csr, description: f.description, host_id: f.host_id })
    form.value = null; toast('Zertifikat ausgestellt', c.common_name); await load(); openDetail(c)
  } catch (e) { err.value = e.message } finally { busy.value = false }
}
const longWarn = computed(() => form.value && form.value.profile !== 'client' && form.value.days > 825)

// ---------------- Details / Aktionen
async function openDetail(c) { err.value = ''; detail.value = await get(base(c)) }
async function renew() {
  busy.value = true
  try { const c = await post(`${base(detail.value)}/renew`); toast(c.le ? 'Bestellung gestartet' : 'Zertifikat erneuert', 'Das alte Zertifikat bleibt bis zum Ablauf gültig'); await load(); openDetail(c) }
  catch (e) { err.value = e.message } finally { busy.value = false }
}
async function doRevoke() {
  busy.value = true
  try { await post(`${base(revoke.value)}/revoke`, { reason: revoke.value.reason }); toast('Zertifikat widerrufen', revoke.value.le ? '' : 'Die Sperrliste wurde aktualisiert'); revoke.value = null; await load(); if (detail.value) openDetail(detail.value) }
  catch (e) { err.value = e.message } finally { busy.value = false }
}
async function leSet(field, value) {
  err.value = ''; busy.value = true
  try { detail.value = { ...detail.value, ...await put(base(detail.value), { [field]: value }), serial: detail.value.serial }
    toast('Gespeichert', field === 'use_web' ? 'Die Weboberfläche verwendet das neue Zertifikat, sobald die Seite neu geladen wird' : ''); load() }
  catch (e) { err.value = e.message; detail.value = { ...detail.value } } finally { busy.value = false }
}
async function exportAgain() {
  err.value = ''; busy.value = true
  try { detail.value = { ...detail.value, ...await post(`${base(detail.value)}/export`), serial: detail.value.serial }; load() }
  catch (e) { err.value = e.message } finally { busy.value = false }
}
async function remove() {
  busy.value = true
  try { await del(base(detail.value)); leDel.value = false; detail.value = null; toast('Gelöscht'); load() }
  catch (e) { err.value = e.message } finally { busy.value = false }
}
async function downloadP12() {
  err.value = ''
  if (p12.value.password.length < 4) { err.value = 'Bitte ein Passwort mit mindestens 4 Zeichen vergeben'; return }
  busy.value = true
  try {
    const r = await api(`${base(detail.value)}/p12`, { method: 'POST', body: { password: p12.value.password, legacy: p12.value.legacy }, raw: true })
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
    const r = await api(`${base(detail.value)}/download?fmt=${fmt}`, { raw: true })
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
const left = c => c.status === 'revoked' ? '' : c.days_left == null || c.days_left < 0 ? '' : c.days_left === 0 ? 'heute' : `${c.days_left} Tage`
const dl = (fmt) => `/api${base(detail.value)}/download?fmt=${fmt}`
</script>
<template>
  <div class="toolbar">
    <div><div class="title">Zertifikate</div><div class="subtitle">{{ ca ? `Von „${ca.name}“ und Let's Encrypt` : 'Ausstellen, erneuern und widerrufen' }}</div></div>
    <span class="grow" />
    <template v-if="ca || le?.ready || certs.length">
      <div class="search" style="width:240px"><Icon name="search" /><input class="input" v-model="q" placeholder="Name, IP, Seriennummer"></div>
      <template v-if="can.edit()">
        <button v-if="ca" class="btn" @click="openNew('csr')"><Icon name="upload" /> CSR signieren…</button>
        <button v-if="ca || le?.ready" class="btn primary" @click="openNew(ca ? 'key' : 'le')"><Icon name="plus" /> Neues Zertifikat</button>
      </template>
    </template>
  </div>
  <div class="content">
    <div v-if="ca === null && !le?.ready && !certs.length" class="empty"><Icon name="lock" /><div class="t">Noch keine Zertifizierungsstelle</div>
      <div class="small" style="margin:6px 0 14px">Bevor Zertifikate ausgestellt werden können, muss die Root-CA oder Let's Encrypt eingerichtet werden.</div>
      <router-link to="/pki/ca" class="btn primary">Zertifizierungsstelle einrichten</router-link></div>

    <template v-else-if="ca !== undefined">
      <div class="segmented" style="margin-bottom:12px">
        <button :class="{ on: filter === 'active' }" @click="filter = 'active'">Gültig <span class="n">{{ counts.active }}</span></button>
        <button :class="{ on: filter === 'expiring' }" @click="filter = 'expiring'">Läuft bald ab <span class="n">{{ counts.expiring }}</span></button>
        <button :class="{ on: filter === 'all' }" @click="filter = 'all'">Alle <span class="n">{{ counts.all }}</span></button>
      </div>
      <div class="table-wrap">
        <table class="list">
          <thead><tr><th>Name</th><th>Weitere Namen</th><th>Typ</th><th>Gültig bis</th><th>Status</th><th>Host</th></tr></thead>
          <tbody>
            <tr v-for="c in list" :key="(c.le ? 'le' : 'c') + c.id" class="click" :class="{ dim: c.status === 'revoked' || c.status === 'expired' }" @click="openDetail(c)">
              <td><b>{{ c.common_name }}</b><div v-if="c.description" class="faint small ellipsis">{{ c.description }}</div></td>
              <td class="mono small muted names">{{ [...c.dns_names.filter(n => n !== c.common_name), ...c.ip_addresses.filter(n => n !== c.common_name)].join(', ') }}</td>
              <td class="small">{{ c.le ? (c.env === 'staging' ? 'Let\'s Encrypt (Test)' : 'Let\'s Encrypt') : PROFILES[c.profile] }}<span class="faint"> · {{ c.source === 'csr' ? 'CSR' : c.key_type_label }}</span></td>
              <td class="small nowrap">{{ fmtDay(c.not_after) }} <span class="faint">{{ left(c) }}</span></td>
              <td><span class="badge" :class="STATUS[c.status][1]">{{ STATUS[c.status][0] }}</span><div v-if="c.running" class="faint small">{{ c.step }}</div><div v-else-if="c.last_error && c.not_after" class="small" style="color:var(--red)">Verlängerung fehlgeschlagen</div><div v-else-if="c.le && !c.export_ok" class="small" style="color:var(--red)">Übergabe fehlgeschlagen</div></td>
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
  <Sheet v-if="form" wide :title="form.mode === 'csr' ? 'CSR signieren' : 'Neues Zertifikat'" :ok-label="form.mode === 'le' ? 'Bestellen' : 'Ausstellen'" :error="err" :busy="busy" @close="form = null" @ok="create">
    <div class="segmented" style="margin-bottom:16px">
      <button v-if="ca" type="button" :class="{ on: form.mode === 'key' }" @click="form.mode = 'key'">Eigene CA</button>
      <button v-if="ca" type="button" :class="{ on: form.mode === 'csr' }" @click="form.mode = 'csr'">CSR signieren</button>
      <button type="button" :class="{ on: form.mode === 'le' }" @click="form.mode = 'le'">Let's Encrypt</button>
    </div>
    <template v-if="form.mode === 'le'">
      <p v-if="!le?.ready" class="hint">Let's Encrypt ist noch nicht eingerichtet. API-Token und Umgebung stehen unter <router-link to="/pki/ca">Zertifizierungsstelle</router-link>.</p>
      <template v-else>
        <p v-if="le.env === 'staging'" class="hint" style="margin-top:0;color:var(--orange)">Testumgebung aktiv: Das Zertifikat wird von Browsern nicht akzeptiert.</p>
        <div class="grid2">
          <label class="field" style="grid-row: span 2"><span>Domainnamen <span class="faint">(je Zeile)</span></span>
            <textarea class="input mono" v-model="form.names" rows="5" spellcheck="false" placeholder="example.com&#10;*.example.com" />
            <small class="hint">„*.example.com“ gilt weder für „example.com“ selbst noch für tiefere Ebenen wie „a.b.example.com“.</small></label>
          <label class="field"><span>Schlüssel</span>
            <select class="input" v-model="form.key_type"><option v-for="(l, k) in KEY_TYPES" :key="k" :value="k">{{ l }}{{ k === 'ec256' ? ' (empfohlen)' : k === 'rsa2048' ? ' (maximal kompatibel)' : '' }}</option></select></label>
          <label class="check"><input type="checkbox" v-model="form.auto_renew"> Automatisch verlängern</label>
        </div>
      </template>
    </template>
    <div v-if="form.mode === 'csr'" style="margin-bottom:16px">
      <div class="field-head"><b>Zertifikatsanforderung (CSR)</b><span class="hint">PEM</span><span class="grow" />
        <label class="btn plain"><Icon name="upload" /> Datei…<input type="file" accept=".csr,.req,.pem,.txt" hidden @change="readCsr"></label></div>
      <textarea class="input mono pem" v-model="form.csr" spellcheck="false" placeholder="-----BEGIN CERTIFICATE REQUEST-----" @blur="parseCsr" />
      <p v-if="csrInfo" class="hint" style="margin-top:6px">CSR gültig · {{ csrInfo.subject || 'ohne Subject' }} · {{ csrInfo.key_type_label }}. Der private Schlüssel bleibt auf dem Gerät.</p>
    </div>
    <div v-if="form.mode !== 'le'" class="grid2">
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
    <p v-if="form.host_id && form.mode !== 'le'" class="hint" style="margin-top:8px">Wird dem Host zugeordnet; Namen und Adressen wurden aus dem Host übernommen.</p>
  </Sheet>

  <!-- Details -->
  <Sheet v-if="detail" wide :title="detail.common_name" hide-ok cancel-label="Schließen" :error="err" @close="detail = null">
    <p v-if="detail.running" class="hint" style="margin-top:0">{{ detail.step }}… Das Fenster kann geschlossen werden, die Bestellung läuft weiter.</p>
    <div v-else-if="detail.last_error" class="error-box" style="margin-bottom:12px">{{ detail.last_error }}<template v-if="detail.not_after && detail.auto_renew && detail.next_attempt"><br>Nächster Versuch frühestens {{ fmtDay(detail.next_attempt) }}.</template></div>
    <div class="group">
      <div class="group-row"><div class="label">Status</div><span class="badge" :class="STATUS[detail.status][1]">{{ STATUS[detail.status][0] }}</span>
        <span v-if="detail.revoked_at" class="small muted">am {{ fmtDay(detail.revoked_at) }} ({{ REASONS[detail.revoke_reason] || detail.revoke_reason }})</span></div>
      <div class="group-row"><div class="label">Namen</div><div class="names"><span v-for="n in [...detail.dns_names, ...detail.ip_addresses]" :key="n" class="badge mono">{{ n }}</span>
        <span v-if="!detail.dns_names.length && !detail.ip_addresses.length" class="small muted">nur Common Name</span></div></div>
      <div v-if="detail.le" class="group-row"><div class="label">Aussteller</div><span class="small val">{{ detail.issuer || "Let's Encrypt" }}{{ detail.env === 'staging' ? ' (Test)' : '' }}</span></div>
      <template v-if="detail.le && detail.status !== 'revoked'">
        <div class="group-row"><div class="label">Automatisch verlängern<small v-if="detail.renew_at">ab {{ fmtDay(detail.renew_at) }}, mit neuem Schlüssel</small></div>
          <Toggle :model-value="detail.auto_renew" :disabled="!can.admin() || busy" @update:model-value="leSet('auto_renew', $event)" /></div>
        <div v-if="detail.env === 'production' && detail.not_after" class="group-row"><div class="label">Für die Weboberfläche verwenden<small>ersetzt ein manuell eingespieltes Zertifikat und wird bei jeder Verlängerung übernommen</small></div>
          <Toggle :model-value="detail.use_web" :disabled="!can.admin() || busy" @update:model-value="leSet('use_web', $event)" /></div>
      </template>
      <template v-if="detail.le && detail.env === 'production' && detail.not_after && detail.status !== 'revoked'">
        <div class="group-row"><div class="label">An andere Dienste übergeben<small>{{ detail.export_result?.path ? `Dateien unter ${detail.export_result.path}, bei jeder Verlängerung aktualisiert` : 'legt Zertifikat und Schlüssel unter /srv/certs ab und lädt eingetragene Empfänger neu' }}</small></div>
          <Toggle :model-value="detail.export" :disabled="!can.admin() || busy || detail.running" @update:model-value="leSet('export', $event)" /></div>
        <template v-if="detail.export && detail.export_result">
          <div v-for="t in detail.export_result.targets" :key="t.name" class="group-row"><div class="label">{{ t.name }}<small :style="t.ok ? '' : 'color:var(--red)'">{{ t.ok ? `übernommen am ${fmtDate(detail.export_result.time)}` : t.message }}</small></div>
            <span class="badge" :class="t.ok ? 'green' : 'red'">{{ t.ok ? 'aktiv' : 'Fehler' }}</span></div>
          <div v-if="detail.export_result.error" class="group-row"><span class="small" style="color:var(--red)">{{ detail.export_result.error }}</span></div>
          <div v-if="can.admin()" class="group-row"><div class="label"><small>{{ detail.export_result.targets.length ? '' : 'Keine Empfänger eingetragen, nur Ablage. ' }}Empfänger stehen auf dem Server in /etc/ipam-certs/targets.json.</small></div>
            <button type="button" class="btn" :disabled="busy || detail.running" @click="exportAgain">Erneut übergeben</button></div>
        </template>
      </template>
      <div class="group-row"><div class="label">Gültig</div><span class="small">{{ fmtDay(detail.not_before) }} – {{ fmtDay(detail.not_after) }}</span></div>
      <div class="group-row"><div class="label">Verwendung</div><span class="small">{{ PROFILES[detail.profile] }}</span></div>
      <div class="group-row"><div class="label">Schlüssel</div><span class="small">{{ detail.key_type_label }} · {{ detail.has_key ? 'im IPAM erzeugt' : 'aus CSR, privater Schlüssel nicht im IPAM' }}</span></div>
      <div v-if="detail.host" class="group-row"><div class="label">Host</div><span class="small">{{ detail.host }}</span></div>
      <div v-if="detail.serial" class="group-row"><div class="label">Seriennummer</div><span class="mono small val">{{ detail.serial }}</span></div>
      <div v-if="detail.fingerprint" class="group-row"><div class="label">SHA-256</div><span class="mono val fp">{{ detail.fingerprint }}</span></div>
      <div class="group-row"><div class="label">Erstellt</div><span class="small muted">{{ fmtDay(detail.created_at) }} von {{ detail.created_by || '–' }}{{ detail.renewed_from ? ' · Erneuerung' : '' }}</span></div>
      <div v-if="detail.description" class="group-row"><div class="label">Beschreibung</div><span class="small val">{{ detail.description }}</span></div>
    </div>

    <template v-if="can.edit() && (!detail.le || detail.not_after)">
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
        <button type="button" class="btn" :disabled="busy || detail.running" @click="renew"><Icon name="refresh" /> {{ detail.status === 'failed' ? 'Erneut versuchen' : 'Erneuern' }}</button>
        <button v-if="!detail.le || (can.admin() && detail.not_after)" type="button" class="btn danger" :disabled="detail.running" @click="revoke = { id: detail.id, le: detail.le, reason: 'superseded' }; err = ''">Widerrufen…</button>
      </template>
      <button v-if="can.admin() && detail.le" type="button" class="btn danger" :disabled="busy || detail.running" @click="leDel = true; err = ''"><Icon name="trash" /> Löschen…</button>
      <button v-else-if="can.admin() && detail.days_left < 0" type="button" class="btn danger" :disabled="busy" @click="remove"><Icon name="trash" /> Löschen</button>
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
    <p class="muted" style="margin-top:0">Das Zertifikat wird {{ revoke.le ? "bei Let's Encrypt widerrufen" : 'in die Sperrliste aufgenommen' }}. Clients, die die Sperrliste prüfen, lehnen es danach ab. Das lässt sich nicht rückgängig machen.</p>
    <label class="field"><span>Grund</span><select class="input" v-model="revoke.reason"><option v-for="[k, l] in Object.entries(REASONS).filter(([k]) => !revoke.le || k !== 'affiliation_changed')" :key="k" :value="k">{{ l }}</option></select></label>
  </Sheet>

  <Confirm v-if="leDel" title="Zertifikat löschen?" :busy="busy" :error="err" @close="leDel = false; err = ''" @ok="remove"
    text="Zertifikat und privater Schlüssel werden aus dem IPAM gelöscht und nicht mehr verlängert. Bereits eingespielte Kopien bleiben bis zum Ablauf gültig." />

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
