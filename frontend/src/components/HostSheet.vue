<script setup>
import { ref, onMounted, computed, nextTick } from 'vue'
import Sheet from './Sheet.vue'
import Toggle from './Toggle.vue'
import Icon from './Icon.vue'
import { get, post, put, del, toast } from '../api.js'

const props = defineProps({ host: Object, preset: Object })
const emit = defineEmits(['close', 'saved'])
const zones = ref([]), networks = ref([])
const error = ref(''), busy = ref(false), confirmDel = ref(false)
const h = ref({
  name: '', zone_id: null, description: '', aliases: [''], ttl: null, dns_enabled: true, create_ptr: true,
  addresses: [{ ip: '', network_id: null, mac: '', duid: '', dhcp: false }],
})

onMounted(async () => {
  const [z, n] = await Promise.all([get('/dns/zones'), get('/networks')])
  zones.value = z.filter(x => x.type === 'primary' && !x.reverse)
  networks.value = n
  if (props.host) {
    const x = props.host
    h.value = { ...x, aliases: x.aliases?.length ? [...x.aliases] : [''],
      addresses: x.addresses.map(a => ({ ip: a.ip, network_id: a.network_id, mac: a.mac || '', duid: a.duid || '', dhcp: a.dhcp })) }
  } else if (props.preset) {
    const p = props.preset
    const net = networks.value.find(n => n.id === p.network_id)
    h.value.name = p.name || ''
    h.value.zone_id = p.zone_id ?? net?.zone_id ?? (zones.value.length === 1 ? zones.value[0].id : null)
    h.value.addresses = [{ ip: p.ip || '', network_id: p.network_id || null, mac: p.mac || '', duid: p.duid || '', dhcp: !!(net?.dhcp_enabled && (p.mac || p.duid)) }]
  } else if (zones.value.length === 1) h.value.zone_id = zones.value[0].id
})

function netOf(a) { return networks.value.find(n => n.id === a.network_id) }
function addAddr() { h.value.addresses.push({ ip: '', network_id: null, mac: '', duid: '', dhcp: false }) }
async function nextFree(a) {
  if (!a.network_id) { error.value = 'Bitte zuerst ein Netz wählen'; return }
  try { a.ip = (await get(`/networks/${a.network_id}/next-free`))[0] } catch (e) { error.value = e.message }
}
function guessNet(a) {
  if (!a.ip) return
  // Netz automatisch zuordnen (nur Anzeige, das Backend ermittelt es ebenfalls)
  const found = networks.value.find(n => inNet(a.ip, n.cidr))
  if (found) a.network_id = found.id
}
function inNet(ip, cidr) {
  if (ip.includes(':') !== cidr.includes(':')) return false
  if (ip.includes(':')) return ip.toLowerCase().startsWith(cidr.split('::')[0].toLowerCase())
  const [base, len] = cidr.split('/')
  const toInt = (s) => s.split('.').reduce((a, o) => (a << 8) + (+o), 0) >>> 0
  const mask = len === '0' ? 0 : (~0 << (32 - +len)) >>> 0
  return (toInt(ip) & mask) === (toInt(base) & mask)
}
// Aliase (CNAME): Liste mit je einem Feld; leere Felder werden beim Speichern ignoriert
const aliasInputs = ref([])
async function addAlias(after = h.value.aliases.length - 1) {
  h.value.aliases.splice(after + 1, 0, '')
  await nextTick()
  aliasInputs.value[after + 1]?.focus()
}
function removeAlias(i) {
  h.value.aliases.splice(i, 1)
  if (!h.value.aliases.length) h.value.aliases.push('')
}
// Gleiche Regel wie beim Erzeugen der Records (bind.py): voll qualifiziert, wenn der Name in einer bekannten Zone liegt
function aliasFqdn(al) {
  const a = (al || '').trim().toLowerCase().replace(/\.$/, '')
  const z = zones.value.find(z => z.id === h.value.zone_id)
  if (!a || !z) return ''
  if (a.includes('.') && zones.value.some(x => a === x.name || a.endsWith('.' + x.name))) return a
  return `${a}.${z.name}`
}

// Hinweis nur, wenn der Alias ergaenzt wird (relativer Name)
function aliasHint(al) {
  const f = aliasFqdn(al)
  return f && f !== (al || '').trim().toLowerCase().replace(/\.$/, '') ? '→ ' + f : ''
}

const fqdn = computed(() => {
  const z = zones.value.find(z => z.id === h.value.zone_id)
  if (!h.value.name) return ''
  return z ? (h.value.name === '@' ? z.name : `${h.value.name}.${z.name}`) : h.value.name
})

async function save() {
  error.value = ''; busy.value = true
  const body = { ...h.value, aliases: h.value.aliases.map(a => a.trim()).filter(Boolean), ttl: h.value.ttl || null,
    addresses: h.value.addresses.map(a => ({ ip: a.ip || null, network_id: a.ip ? null : a.network_id, mac: a.mac || null, duid: a.duid || null, dhcp: a.dhcp })) }
  try {
    const r = props.host ? await put(`/hosts/${props.host.id}`, body) : await post('/hosts', body)
    toast(props.host ? 'Host gespeichert' : 'Host angelegt', `${r.fqdn} → ${r.addresses.map(a => a.ip).join(', ')}`)
    emit('saved', r)
  } catch (e) { error.value = e.message } finally { busy.value = false }
}
async function remove() {
  busy.value = true
  try { await del(`/hosts/${props.host.id}`); toast('Host gelöscht', props.host.fqdn); emit('saved', null) }
  catch (e) { error.value = e.message } finally { busy.value = false }
}
</script>
<template>
  <Sheet :title="host ? 'Host bearbeiten' : 'Neuer Host'" wide :error="error" :busy="busy" @close="emit('close')" @ok="save">
    <div class="grid2">
      <label class="field"><span>Hostname</span><input class="input" v-model="h.name" placeholder="z.B. nas" autofocus></label>
      <label class="field"><span>DNS-Zone</span>
        <select class="input" v-model="h.zone_id"><option :value="null">– keine –</option><option v-for="z in zones" :key="z.id" :value="z.id">{{ z.name }}</option></select>
      </label>
    </div>
    <div class="hint" style="margin-top:4px" v-if="fqdn">FQDN: <b class="mono">{{ fqdn }}</b></div>

    <h3>Adressen</h3>
    <div class="stack">
      <div v-for="(a, i) in h.addresses" :key="i" class="group" style="padding:10px 12px">
        <div class="row">
          <select class="input" v-model="a.network_id" style="width:220px">
            <option :value="null">Netz wählen…</option>
            <option v-for="n in networks" :key="n.id" :value="n.id">{{ n.cidr }} {{ n.name }}</option>
          </select>
          <input class="input mono grow" v-model="a.ip" placeholder="IP-Adresse (leer = nächste freie)" @change="guessNet(a)">
          <button type="button" class="btn" @click="nextFree(a)" title="Nächste freie Adresse ermitteln"><Icon name="wand" /> Nächste freie</button>
          <button type="button" class="btn plain icon" v-if="h.addresses.length > 1" @click="h.addresses.splice(i, 1)"><Icon name="trash" /></button>
        </div>
        <div class="row" style="margin-top:8px">
          <input class="input mono" v-model="a.mac" placeholder="MAC-Adresse" style="width:200px">
          <input v-if="(a.ip || netOf(a)?.cidr || '').includes(':')" class="input mono grow" v-model="a.duid" placeholder="DUID (DHCPv6, optional)">
          <span class="grow" v-else />
          <label class="check" :title="netOf(a) && !netOf(a).dhcp_enabled ? 'DHCP ist in diesem Netz nicht aktiviert' : ''">
            <Toggle v-model="a.dhcp" :disabled="netOf(a) && !netOf(a).dhcp_enabled" /> DHCP-Reservierung
          </label>
        </div>
      </div>
      <div><button type="button" class="btn" @click="addAddr"><Icon name="plus" /> Weitere Adresse</button></div>
    </div>

    <h3>DNS</h3>
    <div class="group">
      <div class="group-row"><div class="label">DNS-Einträge erzeugen<small>A/AAAA-Records in der gewählten Zone</small></div><Toggle v-model="h.dns_enabled" /></div>
      <div class="group-row"><div class="label">PTR-Records erzeugen<small>nur wenn passende Reverse-Zonen existieren</small></div><Toggle v-model="h.create_ptr" /></div>
      <div class="group-row aliases">
        <div class="label">Aliase (CNAME)<small>weitere Namen, die auf diesen Host zeigen, z.B. www oder files</small></div>
        <div class="alias-list">
          <div v-for="(al, i) in h.aliases" :key="i" class="alias-row">
            <span class="alias-fqdn mono" :title="aliasHint(al)">{{ aliasHint(al) }}</span>
            <input :ref="el => (aliasInputs[i] = el)" class="input mono" v-model="h.aliases[i]" placeholder="Alias" spellcheck="false"
              @keydown.enter.prevent="addAlias(i)">
            <button type="button" class="btn plain icon" title="Alias entfernen" :disabled="h.aliases.length === 1 && !al" @click="removeAlias(i)"><Icon name="x" /></button>
          </div>
          <button type="button" class="btn plain add" @click="addAlias()"><Icon name="plus" /> Alias</button>
        </div>
      </div>
      <div class="group-row"><div class="label">TTL<small>leer = Standard der Zone</small></div><input class="input" type="number" v-model.number="h.ttl" style="width:120px"></div>
    </div>
    <label class="field" style="margin-top:12px"><span>Beschreibung</span><textarea class="input" v-model="h.description" rows="2" /></label>

    <template #left>
      <router-link v-if="host && !confirmDel" class="btn" :to="{ path: '/pki/certs', query: { host: host.id } }" @click="emit('close')"><Icon name="lock" /> Zertifikat…</router-link>
      <button v-if="host && !confirmDel" type="button" class="btn danger" @click="confirmDel = true"><Icon name="trash" /> Löschen</button>
      <button v-if="confirmDel" type="button" class="btn danger filled" @click="remove">Wirklich löschen?</button>
    </template>
  </Sheet>
</template>
<style scoped>
.group-row.aliases { align-items: flex-start; }
.group-row.aliases .label { padding-top: 6px; }
.alias-list { display: flex; flex-direction: column; align-items: flex-end; gap: 6px; }
.alias-row { display: flex; align-items: center; gap: 6px; }
.alias-row .input { width: 220px; }
.alias-fqdn { font-size: 11px; color: var(--text-3); max-width: 220px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; text-align: right; }
.alias-list .add { margin-right: 34px; }
</style>
