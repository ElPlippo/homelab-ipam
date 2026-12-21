<script setup>
import { ref, computed, onMounted } from 'vue'
import Icon from '../components/Icon.vue'
import Sheet from '../components/Sheet.vue'
import Toggle from '../components/Toggle.vue'
import LetsEncrypt from '../components/LetsEncrypt.vue'
import { get, post, put, del, toast, can, fmtDate } from '../api.js'

const data = ref(null), busy = ref(false), err = ref(''), setup = ref(null), edit = ref(null), delStep = ref(null), done = ref(null)
const httpCa = `http://${location.host}/pki/ca.crt`
async function load() {
  data.value = await get('/pki/ca')
  const c = data.value.ca
  edit.value = c ? { public_host: c.public_host, default_days: c.default_days, acme_enabled: c.acme_enabled, acme_days: c.acme_days } : null
}
onMounted(load)
const ca = computed(() => data.value?.ca)

function openSetup() {
  err.value = ''
  setup.value = { name: 'Homelab Root CA', organization: '', key_type: 'ec384', years: 10,
    public_host: data.value.defaults.public_host || location.hostname, default_days: 365, acme_enabled: true, acme_days: 30,
    name_constraints: true, domains: (data.value.defaults.permitted_domains || []).join('\n'),
    networks: (data.value.defaults.permitted_networks || []).join('\n') }
}
const lines = t => t.split(/[\s,]+/).map(x => x.trim()).filter(Boolean)
async function create() {
  err.value = ''; busy.value = true
  const { domains, networks, ...body } = setup.value
  if (body.name_constraints) Object.assign(body, { permitted_domains: lines(domains), permitted_networks: lines(networks) })
  try { done.value = await post('/pki/ca', body); setup.value = null; load() }
  catch (e) { err.value = e.message } finally { busy.value = false }
}
const dirty = computed(() => ca.value && edit.value && Object.keys(edit.value).some(k => edit.value[k] !== ca.value[k]))
async function save() {
  busy.value = true
  try { await put('/pki/ca', edit.value); toast('Gespeichert'); load() }
  catch (e) { toast('Fehler', e.message, 'error') } finally { busy.value = false }
}
async function remove() {
  busy.value = true
  try { await del('/pki/ca'); delStep.value = null; toast('Zertifizierungsstelle gelöscht', 'Die Weboberfläche nutzt in wenigen Sekunden wieder die lokale Caddy-CA. Bitte die Seite dann neu laden.'); load() }
  catch (e) { err.value = e.message } finally { busy.value = false }
}
function copy(t) { navigator.clipboard?.writeText(t); toast('Kopiert') }
const fmtDay = v => new Date(v).toLocaleDateString('de-DE', { dateStyle: 'medium' })
const certbot = computed(() => ca.value && `certbot certonly --standalone \\\n  --server ${ca.value.acme_directory} \\\n  -d host.example.lan`)
</script>
<template>
  <div class="toolbar">
    <div><div class="title">Zertifizierungsstelle</div><div class="subtitle">Eigene Root-CA, ACME und Let's Encrypt</div></div>
    <span class="grow" />
    <template v-if="ca">
      <a class="btn" href="/api/pki/ca/download?fmt=pem"><Icon name="download" /> Root-Zertifikat (.crt)</a>
      <button v-if="can.admin()" class="btn primary" :disabled="!dirty || busy" @click="save">Übernehmen</button>
    </template>
  </div>

  <div class="content" v-if="data" style="max-width:900px">
    <!-- noch keine CA -->
    <div v-if="!ca" class="card setup">
      <Icon name="lock" />
      <div class="t">Noch keine Zertifizierungsstelle</div>
      <p class="muted">Das IPAM erstellt eine eigene Root-CA. Mit ihr werden Zertifikate für Server und Clients ausgestellt, die Weboberfläche abgesichert und ein ACME-Server (z. B. für certbot, Traefik, Proxmox) bereitgestellt.</p>
      <p class="muted small">Damit Geräte den Zertifikaten vertrauen, wird das Root-Zertifikat einmalig auf ihnen importiert. Das bisherige Zertifikat der lokalen Caddy-CA wird danach nicht mehr benötigt.</p>
      <button v-if="can.admin()" class="btn primary" @click="openSetup"><Icon name="plus" /> Zertifizierungsstelle einrichten…</button>
      <p v-else class="hint">Nur Administratoren können eine Zertifizierungsstelle einrichten.</p>
    </div>

    <LetsEncrypt v-if="!ca" />

    <template v-if="ca">
      <h2 style="margin-top:0">Root-CA</h2>
      <div class="group">
        <div class="group-row"><div class="label">Name</div><b>{{ ca.name }}</b></div>
        <div v-if="ca.organization" class="group-row"><div class="label">Organisation</div><span>{{ ca.organization }}</span></div>
        <div class="group-row"><div class="label">Gültig</div><span class="small">{{ fmtDay(ca.not_before) }} – {{ fmtDay(ca.not_after) }}</span>
          <span class="badge" :class="ca.days_left < 180 ? 'orange' : 'green'">noch {{ Math.floor(ca.days_left / 365) > 0 ? Math.floor(ca.days_left / 365) + ' Jahre' : ca.days_left + ' Tage' }}</span></div>
        <div class="group-row"><div class="label">Schlüssel</div><span class="small">{{ ca.key_type_label }}</span></div>
        <div class="group-row"><div class="label">Namensbeschränkung<small>Namen, für die Geräte der CA vertrauen</small></div>
          <span v-if="ca.name_constraints" class="small mono">{{ [...ca.name_constraints.domains, ...ca.name_constraints.networks].join(', ') }}</span>
          <span v-else class="badge orange">keine – gilt für jede Domain</span></div>
        <div class="group-row"><div class="label">SHA-256<small>zum Abgleich beim Import auf Geräten</small></div><span class="mono val fp">{{ ca.fingerprint }}</span></div>
        <div class="group-row"><div class="label">Ausgestellte Zertifikate</div>
          <router-link to="/pki/certs" class="small">{{ ca.counts.total }} Zertifikat{{ ca.counts.total === 1 ? '' : 'e' }}{{ ca.counts.revoked ? `, ${ca.counts.revoked} widerrufen` : '' }}</router-link></div>
      </div>
      <p class="hint" style="margin-top:8px">Root-Zertifikat als <a href="/api/pki/ca/download?fmt=pem">PEM (.crt)</a> oder <a href="/api/pki/ca/download?fmt=der">DER (.cer, Windows)</a>. Ohne Anmeldung erreichbar unter <span class="mono">{{ ca.ca_url }}</span>.</p>

      <h2>Einstellungen</h2>
      <div class="group">
        <div class="group-row"><div class="label">Hostname für Sperrliste und CA-Download<small>wird in jedes Zertifikat geschrieben (CRL, AIA); muss für alle Clients per HTTP erreichbar sein</small></div>
          <input class="input mono" v-model="edit.public_host" :disabled="!can.admin()" style="width:260px"></div>
        <div class="group-row"><div class="label">Standard-Laufzeit neuer Zertifikate (Tage)<small>Apple-Geräte akzeptieren Server-Zertifikate mit höchstens 825 Tagen</small></div>
          <input class="input" type="number" min="1" max="3650" v-model.number="edit.default_days" :disabled="!can.admin()" style="width:100px"></div>
      </div>
      <p class="hint" style="margin-top:8px">Sperrliste (CRL): <span class="mono">{{ ca.crl_url }}</span>. Sie wird bei jedem Widerruf neu erzeugt und ist 7 Tage gültig.</p>

      <h2>ACME</h2>
      <div class="group">
        <div class="group-row"><div class="label">ACME-Server<small>Clients wie certbot, acme.sh, Traefik, Caddy oder Proxmox holen und erneuern Zertifikate selbstständig</small></div>
          <Toggle v-model="edit.acme_enabled" :disabled="!can.admin()" /></div>
        <div class="group-row"><div class="label">Laufzeit per ACME ausgestellter Zertifikate (Tage)<small>Clients erneuern automatisch, meist nach zwei Dritteln der Laufzeit</small></div>
          <input class="input" type="number" min="1" max="397" v-model.number="edit.acme_days" :disabled="!can.admin() || !edit.acme_enabled" style="width:100px"></div>
        <div v-if="ca.acme_enabled" class="group-row"><div class="label">Directory-URL</div>
          <span class="mono small val">{{ ca.acme_directory }}</span><button class="btn plain" @click="copy(ca.acme_directory)">Kopieren</button></div>
      </div>
      <div v-if="ca.acme_enabled" class="hint acme-help">
        <p>Voraussetzungen: Der Client muss der Root-CA vertrauen, sein Name muss über den DNS dieses Servers auflösbar sein, und dieser Server muss den Client auf Port 80 (http-01) oder 443 (tls-alpn-01) erreichen können. Per ACME ausgestellte Zertifikate erscheinen nicht in der Zertifikatsliste.</p>
        <p>Beispiel certbot:</p>
        <pre class="mono">{{ certbot }}</pre>
      </div>

      <LetsEncrypt />

      <template v-if="can.admin()">
        <h2>Gefahrenzone</h2>
        <div class="group">
          <div class="group-row"><div class="label">Zertifizierungsstelle löschen<small>Löscht Root-CA und alle ausgestellten Zertifikate aus dem IPAM. Die Weboberfläche nutzt danach wieder die lokale Caddy-CA.</small></div>
            <button class="btn danger" @click="delStep = { confirm: '' }; err = ''">Löschen…</button></div>
        </div>
      </template>
    </template>
  </div>

  <Sheet v-if="setup" wide title="Zertifizierungsstelle einrichten" ok-label="Erstellen" :error="err" :busy="busy" @close="setup = null" @ok="create">
    <div class="grid2">
      <label class="field"><span>Name der CA</span><input class="input" v-model="setup.name" maxlength="64" required></label>
      <label class="field"><span>Organisation <span class="faint">(optional)</span></span><input class="input" v-model="setup.organization" maxlength="64"></label>
      <label class="field"><span>Schlüssel</span>
        <select class="input" v-model="setup.key_type"><option value="ec384">EC P-384 (empfohlen)</option><option value="ec256">EC P-256</option><option value="rsa4096">RSA 4096</option><option value="rsa3072">RSA 3072</option></select></label>
      <label class="field"><span>Laufzeit (Jahre)</span><input class="input" type="number" min="1" max="30" v-model.number="setup.years"></label>
      <label class="field"><span>Hostname für Sperrliste und CA-Download</span><input class="input mono" v-model="setup.public_host" required>
        <small class="hint">z. B. der DNS-Name dieses Servers; wird fest in alle Zertifikate geschrieben</small></label>
      <label class="field"><span>Standard-Laufzeit für Zertifikate (Tage)</span><input class="input" type="number" min="1" max="3650" v-model.number="setup.default_days"></label>
    </div>
    <div class="group" style="margin-top:16px">
      <div class="group-row"><div class="label">ACME-Server aktivieren</div><Toggle v-model="setup.acme_enabled" /></div>
      <div v-if="setup.acme_enabled" class="group-row"><div class="label">Laufzeit per ACME (Tage)</div><input class="input" type="number" min="1" max="397" v-model.number="setup.acme_days" style="width:100px"></div>
      <div class="group-row"><div class="label">Namensbeschränkung<small>empfohlen: Geräte vertrauen der CA nur für diese Namen</small></div><Toggle v-model="setup.name_constraints" /></div>
    </div>
    <div v-if="setup.name_constraints" class="grid2" style="margin-top:16px">
      <label class="field"><span>Erlaubte Domains <span class="faint">(inkl. Subdomains, eine pro Zeile)</span></span>
        <textarea class="input mono" v-model="setup.domains" rows="6" spellcheck="false"></textarea></label>
      <label class="field"><span>Erlaubte IP-Netze <span class="faint">(eine pro Zeile)</span></span>
        <textarea class="input mono" v-model="setup.networks" rows="6" spellcheck="false"></textarea></label>
    </div>
    <div v-else class="error-box" style="margin-top:16px">Ohne Namensbeschränkung kann die CA Zertifikate für <b>jede</b> Domain ausstellen, auch für fremde wie Banken. Wer Bearbeiter-Rechte oder den CA-Schlüssel hat, könnte damit verschlüsselten Verkehr aller Geräte mitlesen, die die CA importiert haben.</div>
    <div class="info-box" style="margin-top:16px">Der Schlüssel der Root-CA wird unverschlüsselt auf diesem Server gespeichert und ist in den IPAM-Backups enthalten. Behandle Backups entsprechend vertraulich. Die Namensbeschränkung lässt sich nachträglich nicht ändern – dafür muss die CA neu erstellt werden. Nach dem Erstellen stellt Caddy die Zertifikate der Weboberfläche mit der neuen CA aus. Importiere deshalb das neue Root-Zertifikat auf deinen Geräten.</div>
  </Sheet>

  <Sheet v-if="done" title="Zertifizierungsstelle erstellt" hide-ok cancel-label="Fertig" @close="done = null">
    <p class="muted" style="margin-top:0">„{{ done.name }}“ ist eingerichtet. In wenigen Sekunden liefert die Weboberfläche ein Zertifikat dieser CA aus. Bis das Root-Zertifikat importiert ist, zeigt der Browser eine Warnung.</p>
    <ol class="steps">
      <li><a :href="httpCa">Root-Zertifikat herunterladen</a> <span class="faint small">(über HTTP, funktioniert auch vor dem Import)</span></li>
      <li>Auf deinen Geräten als vertrauenswürdige Stammzertifizierungsstelle importieren. Fingerprint zum Abgleich:<div class="mono fp" style="margin-top:4px">{{ done.fingerprint }}</div></li>
      <li>Diese Seite neu laden.</li>
    </ol>
  </Sheet>

  <Sheet v-if="delStep" title="Zertifizierungsstelle löschen?" ok-label="Endgültig löschen" danger :error="err" :busy="busy" @close="delStep = null" @ok="delStep.confirm === ca.name ? remove() : (err = 'Der eingegebene Name stimmt nicht überein')">
    <p class="muted">Root-CA „{{ ca.name }}“ und alle {{ ca.counts.total }} ausgestellten Zertifikate werden gelöscht. Bereits verteilte Zertifikate bleiben bis zum Ablauf gültig, können aber nicht mehr widerrufen werden. Das lässt sich nicht rückgängig machen.</p>
    <label class="field" style="margin-top:12px"><span>Zur Bestätigung den Namen der CA eingeben</span><input class="input" v-model="delStep.confirm" :placeholder="ca.name"></label>
  </Sheet>
</template>
<style scoped>
.setup { text-align: center; padding: 40px 32px; max-width: 620px; margin: 24px auto; }
.setup > svg { width: 32px; height: 32px; color: var(--text-3); }
.setup .t { font-size: 16px; font-weight: 500; margin: 12px 0 8px; }
.setup p { margin: 0 0 12px; }
.val { text-align: right; overflow-wrap: anywhere; max-width: 60%; }
.fp { font-size: 11px; }
.acme-help { margin-top: 8px; }
.steps { margin: 12px 0 0; padding-left: 20px; display: flex; flex-direction: column; gap: 10px; font-size: 14px; }
.acme-help p { margin: 0 0 6px; }
.acme-help pre { background: var(--raised); border-radius: var(--r-ctl); padding: 10px 12px; margin: 0; font-size: 12px; box-shadow: inset 0 0 0 1px var(--line); white-space: pre-wrap; color: var(--text-2); }
</style>
