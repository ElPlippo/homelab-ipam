<script setup>
import { ref, onMounted } from 'vue'
import Toggle from '../components/Toggle.vue'
import TlsSettings from '../components/TlsSettings.vue'
import { get, put, toast, can, lines } from '../api.js'

const s = ref(null), ifaces = ref([]), busy = ref(false), err = ref('')
const txt = ref({})
const LIST_KEYS = ['dns_listen_v4', 'dns_listen_v6', 'dns_allowed_extra', 'dhcp_default_dns4', 'dhcp_default_dns6', 'guard_extra_ports']
async function load() {
  const [a, b] = await Promise.all([get('/settings'), get('/system/interfaces')])
  s.value = a; ifaces.value = b
  for (const k of LIST_KEYS) txt.value[k] = (a[k] || []).join(', ')
}
onMounted(load)
function toggleIf(key, name) {
  const arr = s.value[key], i = arr.indexOf(name)
  i >= 0 ? arr.splice(i, 1) : arr.push(name)
}
async function save() {
  err.value = ''; busy.value = true
  const body = { ...s.value }
  for (const k of LIST_KEYS) body[k] = lines(txt.value[k])
  try { s.value = await put('/settings', body); toast('Einstellungen gespeichert', 'Die Dienste werden neu konfiguriert'); load() }
  catch (e) { err.value = e.message } finally { busy.value = false }
}
</script>
<template>
  <div class="toolbar">
    <div><div class="title">Server-Einstellungen</div><div class="subtitle">Adressen, Interfaces und Standardwerte</div></div>
    <span class="grow" />
    <button v-if="can.admin()" class="btn primary" :disabled="busy" @click="save">Übernehmen</button>
  </div>
  <div class="content" v-if="s" style="max-width:900px">
    <div v-if="err" class="error-box" style="margin-bottom:12px">{{ err }}</div>
    <h2 style="margin-top:0">Netzwerk dieses Servers</h2>
    <div class="group">
      <div v-for="i in ifaces.filter(i => i.name !== 'lo')" :key="i.name" class="group-row">
        <span class="dot" :class="i.state === 'UP' ? 'green' : ''" />
        <div class="label"><b>{{ i.name }}</b> <span class="faint mono small">{{ i.mac }}</span><small class="mono">{{ i.addresses.join('  ') }}</small></div>
      </div>
    </div>
    <p class="hint">Ändert sich die IP-Adresse des Servers, hier die DNS-Listen-Adressen anpassen. Die Systemkonfiguration (/etc/dhcpcd.conf) muss separat geändert werden.</p>

    <h2>DNS (BIND)</h2>
    <div class="group">
      <div class="group-row"><div class="label">Listen-Adressen IPv4<small>Adressen, auf denen BIND Anfragen annimmt</small></div><input class="input mono" v-model="txt.dns_listen_v4" style="width:320px"></div>
      <div class="group-row"><div class="label">Listen-Adressen IPv6<small>z.B. ::1 und eine ULA-Adresse des Servers</small></div><input class="input mono" v-model="txt.dns_listen_v6" style="width:320px"></div>
      <div class="group-row"><div class="label">Zusätzlich erlaubte Client-Netze<small>Private Netze (RFC 1918, ULA) sind immer erlaubt; hier z.B. das eigene öffentliche IPv6-Präfix</small></div><input class="input mono" v-model="txt.dns_allowed_extra" style="width:320px" placeholder="2001:db8:1234::/48"></div>
      <div class="group-row"><div class="label">Nameserver-Name für Reverse-Zonen<small>leer = ns.&lt;erste Forward-Zone&gt;</small></div><input class="input mono" v-model="s.dns_ns_name" style="width:320px"></div>
      <div class="group-row"><div class="label">Query-Log aufbewahren (Tage)</div><input class="input" type="number" v-model.number="s.querylog_retention_days" style="width:100px"></div>
    </div>

    <h2>DHCP (Kea)</h2>
    <div class="group">
      <div class="group-row"><div class="label">DHCPv4-Dienst</div><Toggle v-model="s.dhcp4_enabled" /></div>
      <div class="group-row"><div class="label">Interfaces DHCPv4<small>auch für Relay-Verkehr nötig (Interface, auf dem die Relay-Pakete ankommen)</small></div>
        <div class="row"><label v-for="i in ifaces.filter(i => i.name !== 'lo')" :key="i.name" class="check"><input type="checkbox" :checked="s.dhcp_interfaces4.includes(i.name)" @change="toggleIf('dhcp_interfaces4', i.name)"> {{ i.name }}</label></div></div>
      <div class="group-row"><div class="label">DHCPv6-Dienst</div><Toggle v-model="s.dhcp6_enabled" /></div>
      <div class="group-row"><div class="label">Interfaces DHCPv6</div>
        <div class="row"><label v-for="i in ifaces.filter(i => i.name !== 'lo')" :key="i.name" class="check"><input type="checkbox" :checked="s.dhcp_interfaces6.includes(i.name)" @change="toggleIf('dhcp_interfaces6', i.name)"> {{ i.name }}</label></div></div>
      <div class="group-row"><div class="label">Standard-Lease-Zeit (Sekunden)</div><input class="input" type="number" v-model.number="s.dhcp_default_lease" style="width:120px"></div>
      <div class="group-row"><div class="label">Standard-DNS-Server IPv4<small>leer = Listen-Adressen dieses Servers</small></div><input class="input mono" v-model="txt.dhcp_default_dns4" style="width:320px"></div>
      <div class="group-row"><div class="label">Standard-DNS-Server IPv6</div><input class="input mono" v-model="txt.dhcp_default_dns6" style="width:320px"></div>
    </div>

    <h2>Discovery &amp; Backup</h2>
    <div class="group">
      <div class="group-row"><div class="label">Discovery-Intervall (Minuten)</div><input class="input" type="number" v-model.number="s.discovery_interval_min" style="width:100px"></div>
      <div class="group-row"><div class="label">Tägliches Backup ab (Uhr)</div><input class="input" type="number" min="0" max="23" v-model.number="s.backup_hour" style="width:100px"></div>
      <div class="group-row"><div class="label">Automatische Backups behalten</div><input class="input" type="number" v-model.number="s.backup_keep" style="width:100px"></div>
    </div>

    <h2>Weboberfläche &amp; Firewall</h2>
    <div class="group">
      <div class="group-row"><div class="label">HTTP-Port</div><input class="input" type="number" min="1" max="65535" v-model.number="s.web_http_port" style="width:100px"></div>
      <div class="group-row"><div class="label">HTTPS-Port</div><input class="input" type="number" min="1" max="65535" v-model.number="s.web_https_port" style="width:100px"></div>
      <div class="group-row"><div class="label">Nur lokal erreichbar (hinter Reverse-Proxy)<small>Caddy lauscht dann nur auf 127.0.0.1 und ::1, z.B. wenn Nginx Proxy Manager die Ports 80/443 bedient und weiterleitet</small></div><Toggle v-model="s.web_local_only" /></div>
      <div class="group-row"><div class="label">Weitere geschützte Ports<small>nur aus internen Netzen erreichbar, z.B. 80, 81, 443 eines Reverse-Proxys; DNS (53, 853) und die Web-Ports sind immer geschützt</small></div><input class="input mono" v-model="txt.guard_extra_ports" style="width:320px" placeholder="80, 81, 443"></div>
    </div>
    <p class="hint">Nach einer Port-Änderung ist die Weboberfläche nur noch über den neuen Port (bzw. den Reverse-Proxy) erreichbar.</p>

    <TlsSettings />
  </div>
</template>
