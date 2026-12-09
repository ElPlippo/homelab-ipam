<script setup>
import { ref, onMounted, onBeforeUnmount, watch } from 'vue'
import Icon from '../components/Icon.vue'
import BarChart from '../components/BarChart.vue'
import { get, post, toast, can, fmtNum } from '../api.js'

const hours = ref(24), s = ref(null), log = ref([]), q = ref(''), live = ref(true)
async function load() {
  s.value = await get(`/dns/stats?hours=${hours.value}`)
}
async function loadLog() {
  log.value = await get(`/dns/querylog?limit=200&q=${encodeURIComponent(q.value)}`)
}
let t
onMounted(() => { load(); loadLog(); t = setInterval(() => { if (live.value) loadLog() }, 5000) })
onBeforeUnmount(() => clearInterval(t))
watch(hours, load)
const maxOf = (arr) => Math.max(1, ...(arr || []).map(x => x.count))
async function block(d) {
  try { await post('/dns/rpz/rules', { domain: d, action: 'block', wildcard: false }); toast('Blockiert', d) } catch (e) { toast('Fehler', e.message, 'error') }
}
async function allow(d) {
  try { await post('/dns/rpz/rules', { domain: d, action: 'allow', wildcard: false }); toast('Freigegeben', d) } catch (e) { toast('Fehler', e.message, 'error') }
}
const time = (ts) => new Date(ts * 1000).toLocaleTimeString('de-DE')
</script>
<template>
  <div class="toolbar">
    <div><div class="title">DNS-Statistik</div><div class="subtitle">Auswertung des BIND-Query-Logs</div></div>
    <span class="grow" />
    <div class="segmented">
      <button v-for="h in [1, 24, 168]" :key="h" :class="{ on: hours === h }" @click="hours = h">{{ h === 1 ? '1 Std.' : h === 24 ? '24 Std.' : '7 Tage' }}</button>
    </div>
    <button class="btn icon" @click="load(); loadLog()"><Icon name="refresh" /></button>
  </div>
  <div class="content" v-if="s">
    <div class="grid4">
      <div class="card"><div class="lbl">Anfragen</div><div class="big">{{ fmtNum(s.total) }}</div></div>
      <div class="card"><div class="lbl">Blockiert</div><div class="big" style="color:var(--red)">{{ fmtNum(s.blocked) }}</div><div class="faint small">{{ s.blocked_pct }} %</div></div>
      <div class="card"><div class="lbl">Clients</div><div class="big">{{ fmtNum(s.clients) }}</div></div>
      <div class="card"><div class="lbl">Antwortcodes seit Start</div>
        <div class="small" style="margin-top:6px" v-if="s.server.rcodes"><span v-for="(v, k) in s.server.rcodes" :key="k" style="margin-right:10px"><b>{{ fmtNum(v) }}</b> <span class="muted">{{ k }}</span></span></div></div>
    </div>
    <div class="card" style="margin-top:14px"><div class="row"><b class="grow">Verlauf</b><span class="small muted"><i class="dot" style="background:var(--accent)" /> Anfragen &nbsp; <i class="dot red" /> blockiert</span></div>
      <BarChart :series="s.series" :bucket="s.bucket" /></div>
    <div class="grid3" style="margin-top:14px;align-items:start">
      <div v-for="[title, key] in [['Top-Domains', 'top_domains'], ['Top-Clients', 'top_clients'], ['Top blockiert', 'top_blocked']]" :key="key">
        <h3>{{ title }}</h3>
        <div class="group">
          <div v-for="r in s[key]" :key="r.key" class="group-row" style="min-height:30px;padding:5px 12px">
            <div class="grow" style="min-width:0">
              <div class="mono small" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap" :title="r.key">{{ r.key }}</div>
              <div class="bar" :class="{ crit: key === 'top_blocked' }" style="height:3px;margin-top:3px"><i :style="{ width: (100 * r.count / maxOf(s[key])) + '%' }" /></div>
            </div>
            <span class="small muted">{{ fmtNum(r.count) }}</span>
          </div>
          <div v-if="!s[key].length" class="group-row faint">Keine Daten</div>
        </div>
      </div>
    </div>
    <div class="row" style="margin-top:22px"><h2 class="grow" style="margin:0">Letzte Anfragen</h2>
      <label class="check small"><input type="checkbox" v-model="live"> Live</label>
      <div class="search" style="width:220px"><Icon name="search" /><input class="input" v-model="q" placeholder="Domain filtern" @keydown.enter="loadLog"></div></div>
    <div class="table-wrap" style="margin-top:8px;max-height:480px;overflow:auto">
      <table class="list">
        <thead><tr><th>Zeit</th><th>Client</th><th>Domain</th><th>Typ</th><th>Status</th><th /></tr></thead>
        <tbody>
          <tr v-for="(r, i) in log" :key="i">
            <td class="muted small nowrap">{{ time(r.ts) }}</td><td class="mono small">{{ r.client }}</td><td class="mono small">{{ r.qname }}</td><td><span class="badge">{{ r.qtype }}</span></td>
            <td><span v-if="r.blocked" class="badge red">blockiert</span></td>
            <td class="actions" v-if="can.edit()"><button v-if="!r.blocked" class="btn plain small" @click="block(r.qname)">Blockieren</button>
              <button v-else class="btn plain small" @click="allow(r.qname)">Erlauben</button></td>
          </tr>
          <tr v-if="!log.length"><td colspan="6" class="empty">Noch keine Anfragen protokolliert</td></tr>
        </tbody>
      </table>
    </div>
  </div>
</template>
