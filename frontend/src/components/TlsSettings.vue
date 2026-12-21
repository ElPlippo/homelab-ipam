<script setup>
import { ref, computed, onMounted, watch } from 'vue'
import Icon from '../components/Icon.vue'
import Sheet from '../components/Sheet.vue'
import Confirm from '../components/Confirm.vue'
import { get, post, del, toast, can } from '../api.js'

const cur = ref(null), sheet = ref(null), check = ref(null), err = ref(''), busy = ref(false), reset = ref(false)
async function load() { cur.value = await get('/system/tls') }
onMounted(load)

function open() { sheet.value = { cert: '', key: '', passphrase: '' }; check.value = null; err.value = '' }
watch(() => sheet.value && [sheet.value.cert, sheet.value.key, sheet.value.passphrase].join('\0'), () => { check.value = null })

function readFile(field, e) {
  const f = e.target.files[0]; e.target.value = ''
  if (!f) return
  if (f.size > 200000) { err.value = 'Datei ist zu groß'; return }
  const r = new FileReader()
  r.onload = () => {
    const t = String(r.result)
    if (!t.includes('-----BEGIN')) { err.value = `„${f.name}“ ist keine PEM-Datei. Bitte Zertifikat und Schlüssel im PEM-Format (Text) verwenden.`; return }
    // Kombinierte Datei (Zertifikat + Schluessel) direkt aufteilen
    const certs = t.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) || []
    const key = t.match(/-----BEGIN ((?:RSA |EC |ENCRYPTED )?PRIVATE KEY)-----[\s\S]+?-----END \1-----/)
    if (certs.length && key) { sheet.value.cert = certs.join('\n'); sheet.value.key = key[0] }
    else sheet.value[field] = t.trim()
    err.value = ''
  }
  r.readAsText(f)
}

async function submit() {
  err.value = ''; busy.value = true
  try {
    if (!check.value) {
      check.value = (await post('/system/tls', { ...sheet.value, dry_run: true })).check
    } else {
      cur.value = await post('/system/tls', sheet.value)
      sheet.value = null
      toast('Zertifikat installiert', 'Caddy verwendet jetzt das eigene Zertifikat')
    }
  } catch (e) { err.value = e.message } finally { busy.value = false }
}
async function doReset() {
  busy.value = true
  try { cur.value = await del('/system/tls'); reset.value = false; toast('Eigenes Zertifikat entfernt', `Caddy stellt wieder Zertifikate ${caName.value} aus`) }
  catch (e) { toast('Fehler', e.message, 'error') } finally { busy.value = false }
}

const host = location.hostname.replace(/^\[|\]$/g, '').toLowerCase()
function covers(names) {
  return (names || []).some(n => {
    n = n.toLowerCase()
    if (n.startsWith('*.')) { const rest = host.split('.').slice(1).join('.'); return host.includes('.') && rest === n.slice(2) }
    return n === host
  })
}
const fmtDay = v => new Date(v).toLocaleDateString('de-DE', { dateStyle: 'medium' })
const left = c => c.days_left < 0 ? 'abgelaufen' : c.days_left === 0 ? 'läuft heute ab' : `noch ${c.days_left} Tage`
const leftCls = c => c.days_left < 14 ? 'red' : c.days_left < 30 ? 'orange' : 'green'
const caName = computed(() => cur.value?.issuer?.kind === 'ipam' ? `der IPAM-CA „${cur.value.issuer.name}“` : 'der lokalen CA')
const okLabel = computed(() => check.value ? 'Installieren' : 'Prüfen')
</script>
<template>
  <div v-if="cur">
    <div class="tls-head">
      <h2>HTTPS-Zertifikat</h2>
      <button v-if="can.admin() && cur.mode === 'custom'" class="btn" @click="reset = true">Eigenes Zertifikat entfernen</button>
      <button v-if="can.admin()" class="btn" @click="open"><Icon name="upload" /> Zertifikat einspielen…</button>
    </div>
    <div class="group">
      <div class="group-row">
        <div class="label"><b>{{ cur.letsencrypt ? 'Let\'s Encrypt' : cur.mode === 'custom' ? 'Eigenes Zertifikat' : cur.issuer?.kind === 'ipam' ? 'IPAM-CA' : 'Lokale CA' }}</b>
          <small v-if="cur.letsencrypt">Wird unter PKI › Zertifikate verwaltet und bei jeder Verlängerung automatisch übernommen. Alle Namen und Adressen, die nicht unten stehen, erhalten weiterhin eins {{ caName }}.</small>
          <small v-else-if="cur.mode === 'custom'">Für die unten genannten Namen wird dieses Zertifikat ausgeliefert. Alle anderen Namen und Adressen erhalten weiterhin automatisch eins {{ caName }}.</small>
          <small v-else-if="cur.issuer?.kind === 'ipam'">Caddy stellt für jeden Namen und jede Adresse dieses Servers automatisch ein Zertifikat {{ caName }} aus (verwaltet unter PKI › Zertifizierungsstelle).</small>
          <small v-else>Caddy stellt für jeden Namen und jede Adresse dieses Servers automatisch ein Zertifikat der lokalen „Homelab IPAM CA“ aus. Damit der Browser nicht warnt, muss das CA-Zertifikat auf den Geräten importiert sein.</small></div>
        <a v-if="cur.ca_available" class="btn" href="/api/ca.crt"><Icon name="download" /> CA-Zertifikat</a>
      </div>
      <template v-if="cur.cert">
        <div class="group-row"><div class="label">Namen</div><div class="names"><span v-for="n in cur.cert.names" :key="n" class="badge mono">{{ n }}</span></div></div>
        <div class="group-row"><div class="label">Aussteller</div><span class="small val">{{ cur.cert.issuer }}</span></div>
        <div class="group-row"><div class="label">Gültig</div><span class="small">{{ fmtDay(cur.cert.not_before) }} – {{ fmtDay(cur.cert.not_after) }}</span><span class="badge" :class="leftCls(cur.cert)">{{ left(cur.cert) }}</span></div>
        <div class="group-row"><div class="label">SHA-256</div><span class="mono small val fp">{{ cur.cert.fingerprint }}</span></div>
      </template>
      <div v-if="cur.error" class="group-row"><div class="error-box" style="flex:1">Zertifikat nicht lesbar: {{ cur.error }}</div></div>
    </div>
    <p class="hint" style="margin-top:8px">Zertifikatsänderungen werden sofort wirksam und sind von „Übernehmen“ unabhängig.</p>
    <p v-if="cur.cert && !covers(cur.cert.names)" class="hint" style="margin-top:4px">Diese Seite ist über „{{ host }}“ aufgerufen, das nicht im Zertifikat steht. Dafür gilt das Zertifikat {{ caName }}.</p>
  </div>

  <Sheet v-if="sheet" wide title="Zertifikat einspielen" :error="err" :busy="busy" :ok-label="okLabel" @close="sheet = null" @ok="submit">
    <div class="tls-form">
      <div>
        <div class="field-head"><b>Zertifikat</b><span class="hint">mit Zwischenzertifikaten, PEM</span><span class="grow" />
          <label class="btn plain"><Icon name="upload" /> Datei…<input type="file" accept=".pem,.crt,.cer,.txt" hidden @change="readFile('cert', $event)"></label></div>
        <textarea class="input mono pem" v-model="sheet.cert" spellcheck="false" placeholder="-----BEGIN CERTIFICATE-----&#10;…&#10;-----END CERTIFICATE-----" />
      </div>
      <div>
        <div class="field-head"><b>Privater Schlüssel</b><span class="hint">PEM</span><span class="grow" />
          <label class="btn plain"><Icon name="upload" /> Datei…<input type="file" accept=".pem,.key,.txt" hidden @change="readFile('key', $event)"></label></div>
        <textarea class="input mono pem" v-model="sheet.key" spellcheck="false" placeholder="-----BEGIN PRIVATE KEY-----&#10;…&#10;-----END PRIVATE KEY-----" />
      </div>
    </div>
    <div class="row" style="margin-top:12px;align-items:center;gap:12px">
      <span class="small">Passphrase</span><input class="input" type="password" v-model="sheet.passphrase" autocomplete="off" style="width:240px" placeholder="nur bei verschlüsseltem Schlüssel">
    </div>
    <p class="hint" style="margin-top:8px">Eine Datei mit Zertifikat und Schlüssel zusammen wird automatisch aufgeteilt. Die Reihenfolge der Kette ist egal.</p>

    <div v-if="check" class="group" style="margin-top:12px">
      <div class="group-row"><div class="label"><b>Prüfung erfolgreich</b><small>{{ check.chain_length }} Zertifikat{{ check.chain_length > 1 ? 'e' : '' }} in der Kette, Schlüssel passt</small></div><span class="badge green">OK</span></div>
      <div class="group-row"><div class="label">Namen</div><div class="names"><span v-for="n in check.names" :key="n" class="badge mono">{{ n }}</span></div></div>
      <div class="group-row"><div class="label">Aussteller</div><span class="small val">{{ check.issuer }}</span></div>
      <div class="group-row"><div class="label">Gültig</div><span class="small">{{ fmtDay(check.not_before) }} – {{ fmtDay(check.not_after) }}</span><span class="badge" :class="leftCls(check)">{{ left(check) }}</span></div>
      <div v-for="w in check.warnings" :key="w" class="group-row warn"><Icon name="warning" /><span class="small">{{ w }}</span></div>
      <div v-if="!covers(check.names)" class="group-row warn"><Icon name="warning" /><span class="small">„{{ host }}“, über das du gerade zugreifst, ist nicht im Zertifikat enthalten. Dafür gilt weiter das Zertifikat {{ caName }}.</span></div>
    </div>
  </Sheet>
  <Confirm v-if="reset" title="Eigenes Zertifikat entfernen?" ok-label="Entfernen" :busy="busy"
    :text="`Das eigene Zertifikat und der Schlüssel werden vom Server gelöscht. Danach stellt Caddy wieder Zertifikate ${caName} aus.`"
    @close="reset = false" @ok="doReset" />
</template>
<style scoped>
.tls-head { display: flex; align-items: center; gap: 8px; margin: 32px 0 12px; }
.tls-head h2 { margin: 0 auto 0 0; }
.tls-form { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
@media (max-width: 700px) { .tls-form { grid-template-columns: 1fr; } }
.field-head { display: flex; align-items: center; gap: 8px; margin-bottom: 6px; min-height: 28px; }
.pem { width: 100%; min-height: 160px; height: 160px; font-size: 11px; line-height: 15px; white-space: pre; }
.names { display: flex; flex-wrap: wrap; gap: 6px; justify-content: flex-end; max-width: 60%; }
.val { text-align: right; max-width: 60%; overflow-wrap: anywhere; }
.fp { font-size: 11px; }
.group-row.warn { color: var(--orange); gap: 8px; min-height: 0; }
.group-row.warn span { color: var(--text-2); }
.group-row.warn :deep(svg) { width: 16px; height: 16px; flex: none; }
</style>
