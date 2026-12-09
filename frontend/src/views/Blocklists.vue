<script setup>
import { ref, onMounted, computed } from 'vue'
import Icon from '../components/Icon.vue'
import Sheet from '../components/Sheet.vue'
import Toggle from '../components/Toggle.vue'
import { get, post, put, del, toast, can, fmtDate, fmtNum } from '../api.js'

const lists = ref([]), rules = ref([]), presets = ref([]), enabled = ref(true)
const editList = ref(null), editRule = ref(null), err = ref(''), busy = ref(false), refreshing = ref(null)
async function load() {
  const [l, r, p, res] = await Promise.all([get('/dns/rpz/lists'), get('/dns/rpz/rules'), get('/dns/rpz/presets'), get('/dns/resolution')])
  lists.value = l; rules.value = r; presets.value = p; enabled.value = res.rpz_enabled
}
onMounted(load)
const total = computed(() => lists.value.filter(l => l.enabled).reduce((a, l) => a + l.entry_count, 0))
async function saveList() {
  err.value = ''; busy.value = true
  try {
    const b = { name: editList.value.name, url: editList.value.url, enabled: editList.value.enabled, refresh_hours: +editList.value.refresh_hours }
    const r = editList.value.id ? await put(`/dns/rpz/lists/${editList.value.id}`, b) : await post('/dns/rpz/lists', b)
    toast('Blockliste gespeichert', `${r.name}: ${fmtNum(r.entry_count)} Domains`); editList.value = null; load()
  } catch (e) { err.value = e.message } finally { busy.value = false }
}
async function delList() { try { await del(`/dns/rpz/lists/${editList.value.id}`); editList.value = null; load() } catch (e) { err.value = e.message } }
async function refresh(l) {
  refreshing.value = l.id
  try { const r = await post(`/dns/rpz/lists/${l.id}/refresh`); toast('Liste aktualisiert', `${fmtNum(r.entry_count)} Domains`); load() }
  catch (e) { toast('Fehler', e.message, 'error') } finally { refreshing.value = null }
}
async function toggleList(l) {
  try { await put(`/dns/rpz/lists/${l.id}`, { name: l.name, url: l.url, enabled: l.enabled, refresh_hours: l.refresh_hours }) } catch (e) { toast('Fehler', e.message, 'error') }
}
async function saveRule() {
  err.value = ''; busy.value = true
  try {
    const b = { domain: editRule.value.domain, action: editRule.value.action, target: editRule.value.target || '', wildcard: editRule.value.wildcard, comment: editRule.value.comment || '' }
    editRule.value.id ? await put(`/dns/rpz/rules/${editRule.value.id}`, b) : await post('/dns/rpz/rules', b)
    editRule.value = null; load()
  } catch (e) { err.value = e.message } finally { busy.value = false }
}
async function delRule() { try { await del(`/dns/rpz/rules/${editRule.value.id}`); editRule.value = null; load() } catch (e) { err.value = e.message } }
const actLabel = { block: 'Blockieren', allow: 'Erlauben', redirect: 'Umleiten' }
const actBadge = { block: 'red', allow: 'green', redirect: 'purple' }
</script>
<template>
  <div class="toolbar">
    <div><div class="title">Blocklisten</div><div class="subtitle">Response Policy Zone · {{ fmtNum(total) }} Domains aus Listen · {{ rules.length }} eigene Regeln</div></div>
    <span class="grow" />
    <span v-if="!enabled" class="badge orange">RPZ ist deaktiviert (Auflösung &amp; Forwarder)</span>
  </div>
  <div class="content">
    <div class="row"><h2 class="grow" style="margin-top:0">Abonnierte Listen</h2>
      <button v-if="can.edit()" class="btn" @click="editList = { name: '', url: '', enabled: true, refresh_hours: 24 }; err = ''"><Icon name="plus" /> Liste</button></div>
    <div class="table-wrap">
      <table class="list">
        <thead><tr><th style="width:50px">Aktiv</th><th>Name</th><th>Domains</th><th>Aktualisiert</th><th>Status</th><th /></tr></thead>
        <tbody>
          <tr v-for="l in lists" :key="l.id">
            <td><Toggle v-model="l.enabled" @update:model-value="toggleList(l)" :disabled="!can.edit()" /></td>
            <td><b>{{ l.name }}</b><div class="faint small mono" style="max-width:420px;overflow:hidden;text-overflow:ellipsis">{{ l.url }}</div></td>
            <td>{{ fmtNum(l.entry_count) }}</td><td class="small">{{ fmtDate(l.last_update) }} <span class="faint">(alle {{ l.refresh_hours }} h)</span></td>
            <td><span class="badge" :class="l.last_status === 'ok' ? 'green' : l.last_status ? 'red' : ''" :title="l.last_status">{{ l.last_status === 'ok' ? 'OK' : l.last_status ? 'Fehler' : '–' }}</span></td>
            <td class="actions" v-if="can.edit()"><button class="btn plain icon" :disabled="refreshing === l.id" title="Jetzt aktualisieren" @click="refresh(l)"><Icon name="refresh" /></button>
              <button class="btn plain icon" @click="editList = { ...l }; err = ''"><Icon name="pencil" /></button></td>
          </tr>
          <tr v-if="!lists.length"><td colspan="6" class="empty"><Icon name="shield" /><div>Keine Listen abonniert.</div></td></tr>
        </tbody>
      </table>
    </div>

    <div class="row" style="margin-top:22px"><h2 class="grow" style="margin:0">Eigene Regeln</h2>
      <button v-if="can.edit()" class="btn" @click="editRule = { domain: '', action: 'block', target: '', wildcard: true, comment: '' }; err = ''"><Icon name="plus" /> Regel</button></div>
    <div class="table-wrap" style="margin-top:8px">
      <table class="list">
        <thead><tr><th>Domain</th><th>Aktion</th><th>Ziel</th><th>Subdomains</th><th>Kommentar</th></tr></thead>
        <tbody>
          <tr v-for="r in rules" :key="r.id" class="click" @click="can.edit() && (editRule = { ...r }, err = '')">
            <td class="mono"><b>{{ r.domain }}</b></td><td><span class="badge" :class="actBadge[r.action]">{{ actLabel[r.action] }}</span></td>
            <td class="mono">{{ r.target }}</td><td>{{ r.wildcard ? 'ja' : 'nein' }}</td><td class="muted">{{ r.comment }}</td></tr>
          <tr v-if="!rules.length"><td colspan="5" class="empty">Keine eigenen Regeln. „Erlauben" hebt Einträge aus Listen auf (Whitelist).</td></tr>
        </tbody>
      </table>
    </div>
  </div>

  <Sheet v-if="editList" :title="editList.id ? 'Liste bearbeiten' : 'Blockliste abonnieren'" :error="err" :busy="busy" ok-label="Sichern und laden" @close="editList = null" @ok="saveList">
    <div class="stack">
      <div v-if="!editList.id" class="row wrap"><span class="small muted">Vorlage:</span>
        <button v-for="p in presets" :key="p.url" type="button" class="btn sm" @click="editList.name = p.name; editList.url = p.url">{{ p.name }}</button></div>
      <label class="field"><span>Name</span><input class="input" v-model="editList.name"></label>
      <label class="field"><span>URL</span><input class="input mono" v-model="editList.url" placeholder="https://…"></label>
      <div class="hint">Unterstützt Hosts-Dateien, reine Domainlisten und Adblock-Syntax (||domain^).</div>
      <label class="field"><span>Aktualisierung alle … Stunden</span><input class="input" type="number" v-model.number="editList.refresh_hours" style="width:120px"></label>
    </div>
    <template #left><button v-if="editList.id" type="button" class="btn danger" @click="delList"><Icon name="trash" /> Entfernen</button></template>
  </Sheet>
  <Sheet v-if="editRule" :title="editRule.id ? 'Regel bearbeiten' : 'Neue Regel'" :error="err" :busy="busy" @close="editRule = null" @ok="saveRule">
    <div class="stack">
      <label class="field"><span>Domain</span><input class="input mono" v-model="editRule.domain" placeholder="ads.example.com" autofocus></label>
      <div class="segmented">
        <button type="button" v-for="a in ['block', 'allow', 'redirect']" :key="a" :class="{ on: editRule.action === a }" @click="editRule.action = a">{{ actLabel[a] }}</button>
      </div>
      <label v-if="editRule.action === 'redirect'" class="field"><span>Ziel (IP-Adresse oder Name)</span><input class="input mono" v-model="editRule.target"></label>
      <label class="check"><Toggle v-model="editRule.wildcard" /> Auch alle Subdomains</label>
      <label class="field"><span>Kommentar</span><input class="input" v-model="editRule.comment"></label>
    </div>
    <template #left><button v-if="editRule.id" type="button" class="btn danger" @click="delRule"><Icon name="trash" /> Löschen</button></template>
  </Sheet>
</template>
