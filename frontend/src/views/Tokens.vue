<script setup>
import { ref, onMounted } from 'vue'
import Icon from '../components/Icon.vue'
import Sheet from '../components/Sheet.vue'
import { get, post, del, toast, fmtDate } from '../api.js'
const tokens = ref([]), edit = ref(null), created = ref(null), err = ref(''), busy = ref(false)
async function load() { tokens.value = await get('/tokens') }
onMounted(load)
async function create() {
  err.value = ''; busy.value = true
  try { created.value = await post('/tokens', { name: edit.value.name, days: edit.value.days || null }); edit.value = null; load() }
  catch (e) { err.value = e.message } finally { busy.value = false }
}
async function revoke(t) { try { await del(`/tokens/${t.id}`); toast('Token widerrufen', t.name); load() } catch (e) { toast('Fehler', e.message, 'error') } }
function copy() { navigator.clipboard?.writeText(created.value.token); toast('Kopiert') }
const origin = window.location.origin
</script>
<template>
  <div class="toolbar">
    <div><div class="title">API-Tokens</div><div class="subtitle">Zugriff für Skripte, Ansible, Terraform</div></div>
    <span class="grow" />
    <a class="btn" href="/api/docs" target="_blank"><Icon name="doc" /> API-Dokumentation</a>
    <button class="btn primary" @click="edit = { name: '', days: 365 }; err = ''"><Icon name="plus" /> Neues Token</button>
  </div>
  <div class="content">
    <div class="table-wrap">
      <table class="list">
        <thead><tr><th>Name</th><th>Präfix</th><th>Benutzer</th><th>Erstellt</th><th>Zuletzt genutzt</th><th>Läuft ab</th><th /></tr></thead>
        <tbody>
          <tr v-for="t in tokens" :key="t.id"><td><b>{{ t.name }}</b></td><td class="mono">{{ t.prefix }}…</td><td>{{ t.user }} <span class="faint small">({{ t.role }})</span></td>
            <td class="small">{{ fmtDate(t.created_at) }}</td><td class="small">{{ fmtDate(t.last_used) }}</td><td class="small">{{ t.expires_at ? fmtDate(t.expires_at) : 'nie' }}</td>
            <td class="actions"><button class="btn plain danger" @click="revoke(t)">Widerrufen</button></td></tr>
          <tr v-if="!tokens.length"><td colspan="7" class="empty"><Icon name="key" /><div>Keine API-Tokens</div></td></tr>
        </tbody>
      </table>
    </div>
    <h2>Beispiel</h2>
    <pre class="log">curl -H "Authorization: Bearer ipam_…" {{ origin }}/api/networks

# Host mit nächster freier IP und DHCP-Reservierung anlegen
curl -X POST -H "Authorization: Bearer ipam_…" -H "Content-Type: application/json" \
  -d '{"name":"web01","zone_id":1,"addresses":[{"network_id":1,"mac":"aa:bb:cc:dd:ee:ff","dhcp":true}]}' \
  {{ origin }}/api/hosts</pre>
    <p class="hint">Ein Token hat die Rechte des Benutzers, der es erstellt hat.</p>
  </div>
  <Sheet v-if="edit" title="Neues API-Token" :error="err" :busy="busy" ok-label="Erstellen" @close="edit = null" @ok="create">
    <div class="stack">
      <label class="field"><span>Bezeichnung</span><input class="input" v-model="edit.name" placeholder="z.B. ansible" autofocus></label>
      <label class="field"><span>Gültig für (Tage, leer = unbegrenzt)</span><input class="input" type="number" v-model.number="edit.days" style="width:140px"></label>
    </div>
  </Sheet>
  <Sheet v-if="created" title="Token erstellt" hide-ok cancel-label="Fertig" @close="created = null">
    <div class="stack">
      <div class="info-box">Das Token wird nur jetzt angezeigt. Bitte sicher aufbewahren.</div>
      <div class="row"><input class="input mono grow" :value="created.token" readonly @focus="$event.target.select()"><button type="button" class="btn" @click="copy">Kopieren</button></div>
    </div>
  </Sheet>
</template>
