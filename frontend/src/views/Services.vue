<script setup>
import { ref, computed } from 'vue'
import Icon from '../components/Icon.vue'
import Sheet from '../components/Sheet.vue'
import { state, get, post, toast, can, fmtDate } from '../api.js'

const busy = ref(false), logs = ref(null)
const comps = computed(() => Object.entries(state.status?.deploy?.components || {}))
const compName = { firewall: 'Firewall (nftables)', dnsdist: 'DoH-Proxy (dnsdist)', bind: 'BIND-Konfiguration', dns_records: 'DNS-Records', kea_dhcp4: 'Kea DHCPv4', kea_dhcp6: 'Kea DHCPv6', kea_ddns: 'Kea DDNS' }
async function deploy() {
  busy.value = true
  try { const d = await post('/system/deploy?force=true'); state.status.deploy = d
    const bad = Object.values(d.components).filter(c => !c.ok).length
    toast(bad ? 'Deploy mit Fehlern' : 'Konfiguration übernommen', bad ? `${bad} Komponente(n) fehlerhaft` : `in ${d.duration} s`, bad ? 'error' : 'ok')
  } catch (e) { toast('Fehler', e.message, 'error') } finally { busy.value = false }
}
async function restart(u) {
  try { await post(`/system/restart/${u}`); toast('Neu gestartet', u); state.status = await get('/system/status') } catch (e) { toast('Fehler', e.message, 'error') }
}
async function showLogs(s) {
  logs.value = { title: s.label, lines: ['Lade…'] }
  try { logs.value.lines = (await get(`/system/logs/${s.unit}?lines=300`)).lines } catch (e) { logs.value.lines = [e.message] }
}
</script>
<template>
  <div class="toolbar">
    <div><div class="title">Dienste</div><div class="subtitle">Status, Versionen und Deploy</div></div>
    <span class="grow" />
    <button v-if="can.edit()" class="btn primary" :disabled="busy" @click="deploy"><Icon name="refresh" /> {{ busy ? 'Wird übernommen…' : 'Alles neu ausrollen' }}</button>
  </div>
  <div class="content">
    <h2 style="margin-top:0">Systemdienste</h2>
    <div class="table-wrap">
      <table class="list">
        <thead><tr><th /><th>Dienst</th><th>systemd-Unit</th><th>Version</th><th>Status</th><th /></tr></thead>
        <tbody>
          <tr v-for="s in state.status?.services || []" :key="s.unit">
            <td style="width:20px"><span class="dot" :class="s.state === 'active' ? 'green' : 'red'" /></td>
            <td><b>{{ s.label }}</b></td><td class="mono small muted">{{ s.unit }}</td><td class="mono small">{{ s.version }}</td><td>{{ s.state }}</td>
            <td class="actions">
              <button v-if="can.admin()" class="btn plain" @click="showLogs(s)">Protokoll</button>
              <button v-if="can.admin() && s.unit !== 'ipam'" class="btn plain" @click="restart(s.unit)">Neu starten</button></td>
          </tr>
        </tbody>
      </table>
    </div>
    <p class="hint" style="margin-top:8px">BIND, Kea, dnsdist und Caddy kommen aus den offiziellen Paketquellen (ISC, PowerDNS, Caddy) und werden mit <span class="mono">apt upgrade</span> aktualisiert.</p>

    <h2>Letzter Deploy <span class="faint small" style="font-weight:400">{{ fmtDate(state.status?.deploy?.last) }}<template v-if="state.status?.deploy?.duration"> · {{ state.status.deploy.duration }} s</template></span></h2>
    <div class="group">
      <div v-for="[k, v] in comps" :key="k" class="group-row" style="align-items:flex-start">
        <Icon :name="v.ok ? 'check' : 'warning'" :style="{ width: '16px', height: '16px', color: v.ok ? 'var(--green)' : 'var(--red)', marginTop: '2px' }" />
        <div class="label">{{ compName[k] || k }}<small :style="v.ok ? '' : 'color:var(--red);white-space:pre-wrap'">{{ v.message }}</small></div>
        <span class="faint small">{{ fmtDate(v.ts) }}</span>
      </div>
    </div>
    <p class="hint" style="margin-top:8px">Änderungen im IPAM werden automatisch nach etwa einer Sekunde übernommen. Jede Konfiguration wird vor dem Aktivieren geprüft (named-checkconf, Kea config-test, dnsdist --check-config).</p>
  </div>
  <Sheet v-if="logs" :title="'Protokoll: ' + logs.title" wide hide-ok cancel-label="Schließen" @close="logs = null">
    <pre class="log">{{ logs.lines.join('\n') }}</pre>
  </Sheet>
</template>
