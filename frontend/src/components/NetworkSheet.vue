<script setup>
import { ref, onMounted, computed } from 'vue'
import Sheet from './Sheet.vue'
import Toggle from './Toggle.vue'
import Icon from './Icon.vue'
import { get, post, put, toast, lines } from '../api.js'

const props = defineProps({ network: Object, preset: Object })
const emit = defineEmits(['close', 'saved'])
const zones = ref([]), vlans = ref([]), ifaces = ref([])
const error = ref(''), busy = ref(false)
const n = ref({
  cidr: '', name: '', description: '', location: '', vlan_id: null, gateway: '', zone_id: null,
  dhcp_enabled: false, ddns_enabled: false, dhcp_interface: '', lease_time: null,
  dns_servers: '', ntp_servers: '', domain_search: '', options: [], discovery_enabled: false, create_reverse_zone: true,
})
onMounted(async () => {
  const [z, v, i] = await Promise.all([get('/dns/zones'), get('/vlans'), get('/system/interfaces')])
  zones.value = z.filter(x => x.type === 'primary' && !x.reverse)
  vlans.value = v; ifaces.value = i
  if (props.network) {
    const x = props.network
    n.value = { ...x, gateway: x.gateway || '', dns_servers: (x.dns_servers || []).join(', '), ntp_servers: (x.ntp_servers || []).join(', '),
      domain_search: (x.domain_search || []).join(', '), options: (x.options || []).map(o => ({ ...o })), create_reverse_zone: false }
  } else if (props.preset) Object.assign(n.value, props.preset)
})
const v6 = computed(() => n.value.cidr.includes(':'))
async function save() {
  error.value = ''; busy.value = true
  const body = { ...n.value, gateway: n.value.gateway || null, lease_time: n.value.lease_time || null,
    dns_servers: lines(n.value.dns_servers), ntp_servers: lines(n.value.ntp_servers), domain_search: lines(n.value.domain_search),
    options: n.value.options.filter(o => o.name) }
  try {
    const r = props.network ? await put(`/networks/${props.network.id}`, body) : await post('/networks', body)
    toast(props.network ? 'Netz gespeichert' : 'Netz angelegt', r.cidr)
    emit('saved', r)
  } catch (e) { error.value = e.message } finally { busy.value = false }
}
</script>
<template>
  <Sheet :title="network ? `Netz ${network.cidr} bearbeiten` : 'Neues Netz'" wide :error="error" :busy="busy" @close="emit('close')" @ok="save">
    <div class="grid2">
      <label class="field"><span>Netz (CIDR)</span><input class="input mono" v-model="n.cidr" placeholder="192.168.10.0/24 oder fd00:10::/64" autofocus></label>
      <label class="field"><span>Name</span><input class="input" v-model="n.name" placeholder="z.B. Server"></label>
      <label class="field"><span>VLAN</span>
        <select class="input" v-model="n.vlan_id"><option :value="null">– kein VLAN –</option><option v-for="v in vlans" :key="v.id" :value="v.id">{{ v.vid }} – {{ v.name }}</option></select>
      </label>
      <label class="field" v-if="!v6"><span>Gateway</span><input class="input mono" v-model="n.gateway" placeholder="192.168.10.1"></label>
      <label class="field" v-else><span>Gateway</span><input class="input" disabled placeholder="bei IPv6 per Router Advertisement"></label>
      <label class="field"><span>DNS-Zone für Hosts</span>
        <select class="input" v-model="n.zone_id"><option :value="null">– keine –</option><option v-for="z in zones" :key="z.id" :value="z.id">{{ z.name }}</option></select>
      </label>
      <label class="field"><span>Standort</span><input class="input" v-model="n.location" placeholder="optional"></label>
    </div>
    <label class="field" style="margin-top:10px"><span>Beschreibung</span><textarea class="input" v-model="n.description" rows="2" /></label>

    <h3>DHCP</h3>
    <div class="group">
      <div class="group-row"><div class="label">DHCP in diesem Netz<small>{{ v6 ? 'Kea DHCPv6' : 'Kea DHCPv4' }}; die Bereiche legst du danach im Reiter „DHCP" an</small></div><Toggle v-model="n.dhcp_enabled" /></div>
      <div class="group-row"><div class="label">Dynamische Clients im DNS registrieren (DDNS)<small>braucht eine DNS-Zone</small></div><Toggle v-model="n.ddns_enabled" :disabled="!n.zone_id" /></div>
      <div class="group-row"><div class="label">Lease-Zeit (Sekunden)<small>leer = Standard</small></div><input class="input" type="number" v-model.number="n.lease_time" style="width:140px" placeholder="86400"></div>
      <div class="group-row"><div class="label">DNS-Server<small>leer = dieser Server</small></div><input class="input mono" v-model="n.dns_servers" style="width:260px"></div>
      <div class="group-row"><div class="label">NTP-Server</div><input class="input mono" v-model="n.ntp_servers" style="width:260px"></div>
      <div class="group-row"><div class="label">Domain-Suchliste<small>leer = Zone des Netzes</small></div><input class="input" v-model="n.domain_search" style="width:260px"></div>
      <div class="group-row"><div class="label">Interface<small>nur nötig, wenn das Netz direkt am Server hängt und nicht erkannt wird</small></div>
        <select class="input" v-model="n.dhcp_interface" style="width:160px"><option value="">automatisch / Relay</option><option v-for="i in ifaces" :key="i.name" :value="i.name">{{ i.name }}</option></select></div>
    </div>
    <h3>Weitere DHCP-Optionen</h3>
    <div class="stack">
      <div v-for="(o, i) in n.options" :key="i" class="row">
        <input class="input mono" v-model="o.name" placeholder="Name oder Code (z.B. tftp-server-name, 66)" style="width:280px">
        <input class="input mono grow" v-model="o.data" placeholder="Wert">
        <button type="button" class="btn plain icon" @click="n.options.splice(i, 1)"><Icon name="trash" /></button>
      </div>
      <div><button type="button" class="btn" @click="n.options.push({ name: '', data: '' })"><Icon name="plus" /> Option</button></div>
    </div>
    <h3>Weiteres</h3>
    <div class="group">
      <div class="group-row"><div class="label">Discovery<small>Netz regelmäßig per Ping/ARP auf aktive Geräte prüfen</small></div><Toggle v-model="n.discovery_enabled" /></div>
      <div class="group-row"><div class="label">Reverse-Zone anlegen<small>legt die passende in-addr.arpa/ip6.arpa-Zone an, falls nicht vorhanden</small></div><Toggle v-model="n.create_reverse_zone" /></div>
    </div>
  </Sheet>
</template>
