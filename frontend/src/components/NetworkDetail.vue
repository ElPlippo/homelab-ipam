<script setup>
import { ref, computed, onMounted, watch } from 'vue'
import Icon from './Icon.vue'
import Cidr from './Cidr.vue'
import Crumbs from './Crumbs.vue'
import Sheet from './Sheet.vue'
import Confirm from './Confirm.vue'
import NetworkSheet from './NetworkSheet.vue'
import HostSheet from './HostSheet.vue'
import { get, post, put, del, toast, can, fmtDate, fmtDuration, fmtNum } from '../api.js'
import { rangeSize } from '../ipnet.js'

const props = defineProps({ id: Number, path: { type: Array, default: () => [] } })
const emit = defineEmits(['changed'])
const data = ref(null), tab = ref('addr'), filt = ref('all'), q = ref('')
const view = ref(localStorage.getItem('ipam-net-view') || 'map')
watch(view, v => { try { localStorage.setItem('ipam-net-view', v) } catch { /* ignore */ } })
const editNet = ref(false), confirmDel = ref(false), delErr = ref('')
const addr = ref(null)          // ausgewählte Adresse (Dialog)
const hostSheet = ref(null)     // {host} | {preset}
const resv = ref(null)          // Reservierung bearbeiten
const range = ref(null)         // DHCP-Bereich bearbeiten
const busy = ref(false), err = ref('')

async function load() { data.value = await get(`/networks/${props.id}/addresses`) }
onMounted(load)
const net = computed(() => data.value?.network)
const full = computed(() => data.value?.mode === 'full')
const showMap = computed(() => full.value && view.value === 'map')

const STATES = [
  { k: 'host', label: 'Host' },
  { k: 'lease', label: 'DHCP-Lease' },
  { k: 'reserviert', label: 'Reserviert' },
  { k: 'entdeckt', label: 'Entdeckt, nicht dokumentiert' },
  { k: 'gateway', label: 'Gateway' },
]
const stateLabel = { frei: 'Frei', host: 'Host', reserviert: 'Reserviert', lease: 'DHCP-Lease', entdeckt: 'Entdeckt', gateway: 'Gateway', netz: 'Netzadresse', broadcast: 'Broadcast' }

const counts = computed(() => {
  const c = { conflict: 0 }
  for (const i of data.value?.items || []) { c[i.state] = (c[i.state] || 0) + 1; if (i.conflict) c.conflict++ }
  return c
})
const usedCount = computed(() => STATES.reduce((a, s) => a + (counts.value[s.k] || 0), 0))
const poolSize = computed(() => (net.value?.ranges || []).reduce((a, r) => a + rangeSize(r.start, r.end), 0))
const segments = computed(() => {
  const total = net.value?.total || 0
  if (!total || !full.value) return []
  return STATES.filter(s => counts.value[s.k]).map(s => ({ ...s, pct: 100 * counts.value[s.k] / total }))
})

const items = computed(() => {
  let it = data.value?.items || []
  const f = filt.value
  if (f === 'used') it = it.filter(i => !['frei', 'netz', 'broadcast'].includes(i.state))
  else if (f === 'free') it = it.filter(i => i.state === 'frei')
  else if (f === 'conflict') it = it.filter(i => i.conflict)
  else if (f !== 'all') it = it.filter(i => i.state === f)
  if (q.value) { const s = q.value.toLowerCase(); it = it.filter(i => (i.ip + ' ' + (i.name || '') + ' ' + (i.mac || '') + ' ' + (i.lease?.mac || '')).toLowerCase().includes(s)) }
  return it
})
function pickState(k) {
  filt.value = filt.value === k ? 'all' : k
  if (filt.value !== 'all') view.value = 'list'
}

// IP-Map: 16 Adressen pro Zeile, links der Offset der Zeile
const lastPart = (ip) => ip.includes(':') ? ip.split(':').pop() || '0' : ip.split('.').pop()
const mapRows = computed(() => {
  const all = data.value?.items || [], rows = []
  for (let i = 0; i < all.length; i += 16) {
    const first = all[i].ip
    const off = first.includes(':') ? ':' + lastPart(first) : '.' + lastPart(first)
    rows.push({ off, cells: all.slice(i, i + 16) })
  }
  return rows
})
const conflictMsg = (a) => a.conflict ? `\nKonflikt: ${a.conflict}` : ''

async function openHost(id) { hostSheet.value = { host: await get(`/hosts/${id}`) } }
function newHostFor(a) {
  const mac = a.lease?.mac || a.discovered?.mac || a.mac || ''
  hostSheet.value = { preset: { ip: a.ip, network_id: net.value.id, mac, duid: a.lease?.duid || '', name: (a.lease?.hostname || '').split('.')[0] } }
  addr.value = null
}
async function discover() {
  busy.value = true
  try { const r = await post(`/networks/${props.id}/discover`); toast('Scan abgeschlossen', `${r.found} aktive Adressen gefunden`); await load() }
  catch (e) { toast('Scan fehlgeschlagen', e.message, 'error') } finally { busy.value = false }
}
async function removeNet(force = false) {
  try { await del(`/networks/${props.id}${force ? '?force=true' : ''}`); toast('Netz gelöscht', net.value.cidr); emit('changed', 'deleted') }
  catch (e) { delErr.value = e.message }
}
async function saveResv() {
  err.value = ''; busy.value = true
  try {
    const body = { ip: resv.value.ip, name: resv.value.name, description: resv.value.description || '' }
    resv.value.id ? await put(`/reservations/${resv.value.id}`, body) : await post('/reservations', body)
    resv.value = null; addr.value = null; await load()
  } catch (e) { err.value = e.message } finally { busy.value = false }
}
async function delResv(id) {
  try { await del(`/reservations/${id}`); addr.value = null; await load() } catch (e) { toast('Fehler', e.message, 'error') }
}
async function saveRange() {
  err.value = ''; busy.value = true
  try {
    const body = { start: range.value.start, end: range.value.end, description: range.value.description || '' }
    range.value.id ? await put(`/ranges/${range.value.id}`, body) : await post(`/networks/${props.id}/ranges`, body)
    range.value = null; await load()
  } catch (e) { err.value = e.message } finally { busy.value = false }
}
async function delRange(r) {
  try { await del(`/ranges/${r.id}`); await load() } catch (e) { toast('Fehler', e.message, 'error') }
}
function suggestRange() {
  const [base, len] = net.value.cidr.split('/')
  if (net.value.family === 4 && +len >= 16) {
    const p = base.split('.').map(Number), size = 2 ** (32 - +len)
    const n0 = p.reduce((a, o) => a * 256 + o, 0)
    const start = n0 + Math.floor(size / 2), end = n0 + size - 2
    const ip = (n) => [24, 16, 8, 0].map(s => Math.floor(n / 2 ** s) % 256).join('.')
    return { start: ip(start), end: ip(end) }
  }
  if (net.value.family === 6) { const pre = base.replace(/::$/, ''); return { start: pre + '::1000', end: pre + '::1fff' } }
  return { start: '', end: '' }
}
async function delLease(a) {
  try { await del(`/dhcp/leases/${net.value.family}/${a.ip}`); toast('Lease freigegeben', a.ip); addr.value = null; await load() }
  catch (e) { toast('Fehler', e.message, 'error') }
}
function hostSaved() { hostSheet.value = null; load() }
</script>

<template>
  <template v-if="net">
    <Crumbs :path="path" />
    <header class="detail-head">
      <div class="grow" style="min-width:0">
        <h1><Cidr :value="net.cidr" /></h1>
        <div class="name">{{ net.name || 'Netz ohne Namen' }}</div>
        <div class="meta">
          <span><Icon name="network" />IPv{{ net.family }}</span>
          <span v-if="net.vlan"><Icon name="tag" />VLAN {{ net.vlan.vid }} · {{ net.vlan.name }}</span>
          <span v-if="net.gateway"><Icon name="arrows" />Gateway <span class="mono">{{ net.gateway }}</span></span>
          <span v-if="net.zone"><Icon name="globe" />{{ net.zone }}</span>
          <span :class="{ off: !net.dhcp_enabled }"><span class="dot" :class="{ green: net.dhcp_enabled }" />DHCP {{ net.dhcp_enabled ? 'aktiv' : 'aus' }}<template v-if="net.dhcp_enabled && net.ddns_enabled">, mit DDNS</template></span>
          <span v-if="net.discovery_enabled"><Icon name="radar" />Scan zuletzt {{ fmtDate(net.last_discovery) }}</span>
        </div>
      </div>
      <template v-if="can.edit()">
        <button class="btn" :disabled="busy" @click="discover" title="Netz jetzt per Ping/ARP scannen"><Icon name="radar" /> {{ busy ? 'Scannt…' : 'Scannen' }}</button>
        <button class="btn" @click="editNet = true"><Icon name="pencil" /> Bearbeiten</button>
        <button class="btn icon danger" title="Netz löschen" @click="confirmDel = true"><Icon name="trash" /></button>
      </template>
    </header>

    <!-- Kennzahlen -->
    <div class="stats">
      <div class="stat">
        <div class="lbl">Belegt</div>
        <div class="val">{{ fmtNum(net.used) }} <small v-if="net.family === 4">von {{ fmtNum(net.total) }}</small></div>
        <div class="sub">{{ net.utilization != null ? net.utilization + ' % des Netzes' : 'Adressen in Verwendung' }}</div>
      </div>
      <div class="stat">
        <div class="lbl">Frei</div>
        <div class="val">{{ net.family === 4 ? fmtNum(net.total - net.used) : '–' }}</div>
        <div class="sub">{{ net.family === 4 ? 'nutzbare Adressen' : 'IPv6: praktisch unbegrenzt' }}</div>
      </div>
      <div class="stat">
        <div class="lbl">DHCP-Pool</div>
        <div class="val">{{ net.ranges.length ? fmtNum(poolSize) : '–' }}</div>
        <div class="sub">{{ net.ranges.length ? `${net.ranges.length} ${net.ranges.length === 1 ? 'Bereich' : 'Bereiche'}` : 'kein dynamischer Bereich' }}</div>
      </div>
      <div class="stat" :class="{ alert: counts.conflict }">
        <div class="lbl">Konflikte</div>
        <div class="val">{{ counts.conflict }}</div>
        <div class="sub">{{ counts.conflict ? 'prüfen' : 'keine Auffälligkeiten' }}</div>
      </div>
    </div>

    <!-- Belegung nach Zustand -->
    <div v-if="full && segments.length" class="composition">
      <div class="track">
        <i v-for="s in segments" :key="s.k" :class="'st-' + s.k" :style="{ width: s.pct + '%' }" :title="`${s.label}: ${counts[s.k]}`" />
      </div>
      <div class="legend">
        <button v-for="s in STATES" :key="s.k" :class="{ on: filt === s.k }" @click="pickState(s.k)">
          <i :class="'st-' + s.k" />{{ s.label }} <b>{{ counts[s.k] || 0 }}</b></button>
        <button :class="{ on: filt === 'frei' }" @click="pickState('frei')"><i class="st-frei" />Frei <b>{{ counts.frei || 0 }}</b></button>
        <span v-if="net.ranges.length"><i class="st-pool" />DHCP-Bereich</span>
      </div>
    </div>

    <div class="tabs">
      <button :class="{ on: tab === 'addr' }" @click="tab = 'addr'">Adressen <span class="n">{{ usedCount }}</span></button>
      <button :class="{ on: tab === 'dhcp' }" @click="tab = 'dhcp'">DHCP <span class="n">{{ net.ranges.length }}</span></button>
      <button :class="{ on: tab === 'info' }" @click="tab = 'info'">Details</button>
    </div>

    <!-- ===================== Adressen ===================== -->
    <template v-if="tab === 'addr'">
      <div class="filterbar">
        <div class="segmented" v-if="full">
          <button :class="{ on: view === 'map' }" @click="view = 'map'"><Icon name="grid" style="width:14px;height:14px" /> Karte</button>
          <button :class="{ on: view === 'list' }" @click="view = 'list'"><Icon name="list" style="width:14px;height:14px" /> Liste</button>
        </div>
        <div class="segmented" v-if="!showMap">
          <button :class="{ on: filt === 'all' }" @click="filt = 'all'">Alle</button>
          <button :class="{ on: filt === 'used' }" @click="filt = 'used'">Belegt</button>
          <button v-if="full" :class="{ on: filt === 'free' }" @click="filt = 'free'">Frei</button>
          <button :class="{ on: filt === 'conflict' }" @click="filt = 'conflict'">Konflikte <span v-if="counts.conflict" class="n" style="color:var(--red)">{{ counts.conflict }}</span></button>
        </div>
        <button v-if="!showMap && stateLabel[filt]" class="btn sm" @click="filt = 'all'" title="Filter entfernen">
          {{ stateLabel[filt] }} <Icon name="x" style="width:12px;height:12px" /></button>
        <span class="grow" />
        <div class="search" style="width:240px" v-if="!showMap"><Icon name="search" /><input class="input" v-model="q" placeholder="IP, Name, MAC"></div>
        <button v-if="can.edit()" class="btn primary" @click="hostSheet = { preset: { network_id: net.id } }"><Icon name="plus" /> Host</button>
      </div>
      <div v-if="!full" class="info-box" style="margin-bottom:12px">Großes Netz: Es werden nur belegte Adressen angezeigt. „Host" vergibt automatisch die nächste freie Adresse.</div>

      <div v-if="showMap" class="ipmap">
        <template v-for="r in mapRows" :key="r.off">
          <div class="off">{{ r.off }}</div>
          <button v-for="a in r.cells" :key="a.ip" class="ipcell" :class="[a.state, { range: a.in_range, conflict: a.conflict }]"
            :title="`${a.ip} · ${stateLabel[a.state]}${a.name ? ' · ' + a.name : ''}${a.in_range ? ' · im DHCP-Bereich' : ''}${conflictMsg(a)}`"
            @click="addr = a">{{ lastPart(a.ip) }}</button>
        </template>
      </div>

      <div v-else class="table-wrap">
        <table class="list">
          <thead><tr><th style="width:170px">Adresse</th><th style="width:150px">Status</th><th>Name</th><th>MAC</th><th>DHCP</th><th>Hinweis</th></tr></thead>
          <tbody>
            <tr v-for="a in items.slice(0, 1500)" :key="a.ip" class="click" :class="{ dim: ['frei', 'netz', 'broadcast'].includes(a.state) }"
              @click="addr = a" @dblclick="a.host_id && openHost(a.host_id)">
              <td class="mono">{{ a.ip }}</td>
              <td><span class="row" style="gap:8px"><i class="legend-sq" :class="'st-' + (['netz', 'broadcast'].includes(a.state) ? 'frei' : a.state)" />{{ stateLabel[a.state] }}</span></td>
              <td>{{ a.name }}</td>
              <td class="mono muted">{{ a.mac || a.lease?.mac || '' }}</td>
              <td><span v-if="a.dhcp" class="muted">Reservierung</span><span v-else-if="a.in_range" class="faint">Pool</span></td>
              <td><span v-if="a.conflict" class="badge red" :title="a.conflict"><Icon name="warning" style="width:12px;height:12px" /> {{ a.conflict }}</span>
                <span v-else-if="a.discovered" class="faint small">gesehen {{ fmtDate(a.discovered.last_seen) }}</span></td>
            </tr>
            <tr v-if="!items.length"><td colspan="6" class="empty">Keine Adressen für diesen Filter</td></tr>
          </tbody>
        </table>
        <div v-if="items.length > 1500" class="hint" style="padding:12px">Es werden die ersten 1.500 von {{ fmtNum(items.length) }} Einträgen angezeigt. Suche oder Filter grenzen die Liste ein.</div>
      </div>
    </template>

    <!-- ===================== DHCP ===================== -->
    <template v-if="tab === 'dhcp'">
      <div v-if="!net.dhcp_enabled" class="info-box" style="margin-bottom:16px">DHCP ist für dieses Netz aus. Unter „Bearbeiten" lässt es sich einschalten.</div>
      <div class="row" style="margin-bottom:12px"><h2 class="grow" style="margin:0">Dynamische Bereiche</h2>
        <button v-if="can.edit()" class="btn" @click="range = { ...suggestRange(), description: '' }; err = ''"><Icon name="plus" /> Bereich</button></div>
      <div class="table-wrap">
        <table class="list">
          <thead><tr><th>Erste Adresse</th><th>Letzte Adresse</th><th class="num">Adressen</th><th>Beschreibung</th><th /></tr></thead>
          <tbody>
            <tr v-for="r in net.ranges" :key="r.id"><td class="mono">{{ r.start }}</td><td class="mono">{{ r.end }}</td>
              <td class="num mono">{{ fmtNum(rangeSize(r.start, r.end)) }}</td><td>{{ r.description }}</td>
              <td class="actions"><template v-if="can.edit()"><button class="btn plain icon" title="Bearbeiten" @click="range = { ...r }; err = ''"><Icon name="pencil" /></button>
                <button class="btn plain icon" title="Löschen" @click="delRange(r)"><Icon name="trash" /></button></template></td></tr>
            <tr v-if="!net.ranges.length"><td colspan="5" class="empty">Kein dynamischer Bereich, es werden nur Reservierungen bedient</td></tr>
          </tbody>
        </table>
      </div>
      <h2>Optionen für Clients</h2>
      <div class="kv">
        <div>Gateway</div><div class="mono">{{ net.gateway || '–' }}</div>
        <div>DNS-Server</div><div><span v-if="net.dns_servers?.length" class="mono">{{ net.dns_servers.join(', ') }}</span><span v-else class="muted">dieser Server</span></div>
        <div>Domain</div><div class="mono">{{ net.zone || '–' }}</div>
        <div>Suchliste</div><div class="mono">{{ net.domain_search?.length ? net.domain_search.join(', ') : (net.zone || '–') }}</div>
        <div>NTP</div><div class="mono">{{ net.ntp_servers?.join(', ') || '–' }}</div>
        <div>Lease-Zeit</div><div>{{ net.lease_time ? fmtDuration(net.lease_time) : 'Standard' }}</div>
        <div>DDNS</div><div>{{ net.ddns_enabled ? 'aktiv in ' + net.zone : 'aus' }}</div>
        <div>Weitere Optionen</div><div class="mono">{{ net.options?.length ? net.options.map(o => o.name + '=' + o.data).join('; ') : '–' }}</div>
      </div>
      <p class="hint" style="margin-top:16px">Aktive Leases: <router-link :to="'/dhcp/leases?network=' + net.id + '&family=' + net.family">DHCP › Leases</router-link></p>
    </template>

    <!-- ===================== Details ===================== -->
    <template v-if="tab === 'info'">
      <div class="kv">
        <div>Netz</div><div><Cidr :value="net.cidr" /></div>
        <div>Name</div><div>{{ net.name || '–' }}</div>
        <div>Beschreibung</div><div style="white-space:pre-wrap">{{ net.description || '–' }}</div>
        <div>Standort</div><div>{{ net.location || '–' }}</div>
        <div>VLAN</div><div>{{ net.vlan ? `${net.vlan.vid} · ${net.vlan.name}` : '–' }}</div>
        <div>DNS-Zone</div><div>{{ net.zone || '–' }}</div>
        <div>Discovery</div><div>{{ net.discovery_enabled ? 'aktiv' : 'aus' }}, zuletzt {{ fmtDate(net.last_discovery) }}</div>
        <div>Adressen gesamt</div><div class="mono">{{ fmtNum(net.total) }}</div>
      </div>
    </template>
  </template>

  <!-- Adress-Dialog -->
  <Sheet v-if="addr" :title="addr.ip" hide-ok cancel-label="Schließen" @close="addr = null">
    <div class="kv plain">
      <div>Status</div><div class="row" style="gap:8px"><i class="legend-sq" :class="'st-' + (['netz', 'broadcast'].includes(addr.state) ? 'frei' : addr.state)" />{{ stateLabel[addr.state] }}</div>
      <template v-if="addr.name"><div>Name</div><div>{{ addr.name }}</div></template>
      <template v-if="addr.mac"><div>MAC</div><div class="mono">{{ addr.mac }}</div></template>
      <template v-if="addr.lease"><div>Lease</div><div><span class="mono">{{ addr.lease.mac || addr.lease.duid }}</span> · {{ addr.lease.hostname || 'ohne Hostname' }} · läuft ab {{ fmtDate(addr.lease.expires) }}</div></template>
      <template v-if="addr.discovered"><div>Scan</div><div>zuletzt gesehen {{ fmtDate(addr.discovered.last_seen) }} <span class="mono">{{ addr.discovered.mac }}</span></div></template>
      <template v-if="addr.in_range"><div>DHCP</div><div>liegt in einem dynamischen Bereich</div></template>
    </div>
    <div v-if="addr.conflict" class="error-box" style="margin-top:12px">{{ addr.conflict }}</div>
    <div class="row wrap" style="margin-top:20px" v-if="can.edit()">
      <button v-if="addr.host_id" class="btn primary" @click="openHost(addr.host_id); addr = null"><Icon name="pencil" /> Host bearbeiten</button>
      <button v-if="['frei', 'lease', 'entdeckt'].includes(addr.state)" class="btn primary" @click="newHostFor(addr)"><Icon name="server" /> Host anlegen</button>
      <button v-if="['frei', 'entdeckt'].includes(addr.state)" class="btn" @click="resv = { ip: addr.ip, name: '' }; err = ''"><Icon name="lock" /> Reservieren</button>
      <button v-if="addr.reservation_id" class="btn" @click="resv = { id: addr.reservation_id, ip: addr.ip, name: addr.name }; err = ''"><Icon name="pencil" /> Reservierung bearbeiten</button>
      <button v-if="addr.reservation_id" class="btn danger" @click="delResv(addr.reservation_id)"><Icon name="trash" /> Reservierung aufheben</button>
      <button v-if="addr.lease" class="btn danger" @click="delLease(addr)">Lease freigeben</button>
    </div>
  </Sheet>

  <Sheet v-if="resv" :title="resv.id ? 'Reservierung bearbeiten' : 'Adresse reservieren'" :error="err" :busy="busy" @close="resv = null" @ok="saveResv">
    <div class="stack">
      <div class="hint">Eine Reservierung hält eine Adresse frei, etwa für statisch konfigurierte Geräte, ohne DNS- oder DHCP-Einträge zu erzeugen.</div>
      <label class="field"><span>Adresse</span><input class="input mono" v-model="resv.ip"></label>
      <label class="field"><span>Bezeichnung</span><input class="input" v-model="resv.name" autofocus></label>
    </div>
  </Sheet>

  <Sheet v-if="range" :title="range.id ? 'DHCP-Bereich bearbeiten' : 'Neuer DHCP-Bereich'" :error="err" :busy="busy" @close="range = null" @ok="saveRange">
    <div class="grid2">
      <label class="field"><span>Erste Adresse</span><input class="input mono" v-model="range.start"></label>
      <label class="field"><span>Letzte Adresse</span><input class="input mono" v-model="range.end"></label>
    </div>
    <div class="hint" style="margin-top:8px" v-if="rangeSize(range.start, range.end)">{{ fmtNum(rangeSize(range.start, range.end)) }} Adressen</div>
    <label class="field" style="margin-top:12px"><span>Beschreibung</span><input class="input" v-model="range.description"></label>
  </Sheet>

  <HostSheet v-if="hostSheet" :host="hostSheet.host" :preset="hostSheet.preset" @close="hostSheet = null" @saved="hostSaved" />
  <NetworkSheet v-if="editNet" :network="net" @close="editNet = false" @saved="editNet = false; load(); emit('changed')" />
  <Confirm v-if="confirmDel" title="Netz löschen?" :error="delErr" :ok-label="delErr ? 'Inklusive Host-Adressen löschen' : 'Löschen'"
    :text="`Das Netz ${net.cidr} wird mit allen DHCP-Bereichen und Reservierungen gelöscht.`"
    @close="confirmDel = false; delErr = ''" @ok="removeNet(!!delErr)" />
</template>
