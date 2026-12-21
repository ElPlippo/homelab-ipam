<script setup>
import { ref, onMounted, computed } from 'vue'
import Icon from '../components/Icon.vue'
import BarChart from '../components/BarChart.vue'
import { get, state, fmtNum } from '../api.js'

const nets = ref([]), stats = ref(null), loading = ref(true)
onMounted(async () => {
  try {
    const [n, s] = await Promise.all([get('/networks'), get('/dns/stats?hours=24').catch(() => null)])
    nets.value = n; stats.value = s
  } finally { loading.value = false }
})
const top = computed(() => [...nets.value].filter(n => n.family === 4).sort((a, b) => (b.utilization || 0) - (a.utilization || 0)).slice(0, 8))
const c = computed(() => state.status?.counts || {})
const services = computed(() => state.status?.services || [])
const comps = computed(() => Object.entries(state.status?.deploy?.components || {}))
const compName = { firewall: 'Firewall', dnsdist: 'DoH-Proxy', bind: 'BIND-Konfiguration', dns_records: 'DNS-Records', kea_dhcp4: 'DHCPv4', kea_dhcp6: 'DHCPv6', kea_ddns: 'DDNS' }
</script>
<template>
  <div class="toolbar"><div><div class="title">Übersicht</div><div class="subtitle">Zustand des DDI-Systems</div></div></div>
  <div class="content">
    <router-link v-if="state.status?.le_errors?.length" to="/pki/certs" class="error-box" style="display:block;margin-bottom:14px;text-decoration:none">
      Let's Encrypt: {{ state.status.le_errors.map(e => e.name).join(', ') }} konnte nicht ausgestellt, verlängert oder übergeben werden. Details unter Zertifikate.</router-link>
    <div class="grid4">
      <router-link to="/ipam" class="card" style="color:inherit;text-decoration:none"><div class="lbl">Netze</div><div class="big">{{ c.networks ?? '–' }}</div><div class="faint small">{{ c.blocks ?? 0 }} Blöcke</div></router-link>
      <router-link to="/hosts" class="card" style="color:inherit;text-decoration:none"><div class="lbl">Hosts</div><div class="big">{{ c.hosts ?? '–' }}</div><div class="faint small">{{ c.addresses ?? 0 }} Adressen</div></router-link>
      <router-link to="/dhcp/leases" class="card" style="color:inherit;text-decoration:none"><div class="lbl">Aktive Leases</div><div class="big">{{ c.leases4 ?? '–' }}<span class="muted" style="font-size:15px"> / {{ c.leases6 ?? '–' }}</span></div><div class="faint small">IPv4 / IPv6</div></router-link>
      <router-link to="/dns/stats" class="card" style="color:inherit;text-decoration:none"><div class="lbl">DNS-Anfragen (24 h)</div><div class="big">{{ fmtNum(stats?.total) }}</div><div class="faint small">{{ fmtNum(stats?.blocked) }} blockiert ({{ stats?.blocked_pct ?? 0 }} %)</div></router-link>
    </div>

    <div class="grid2" style="margin-top:18px;align-items:start">
      <div>
        <h2>Dienste</h2>
        <div class="group">
          <div v-for="s in services" :key="s.unit" class="group-row">
            <span class="dot" :class="s.state === 'active' ? 'green' : 'red'" />
            <div class="label">{{ s.label }}<small>{{ s.unit }}</small></div>
            <span class="badge mono">{{ s.version }}</span>
          </div>
        </div>
        <h2>Deploy-Status</h2>
        <div class="group">
          <div v-for="[k, v] in comps" :key="k" class="group-row">
            <Icon :name="v.ok ? 'check' : 'warning'" :style="{ width: '16px', height: '16px', color: v.ok ? 'var(--green)' : 'var(--red)' }" />
            <div class="label">{{ compName[k] || k }}<small :style="v.ok ? '' : 'color:var(--red)'">{{ v.message }}</small></div>
          </div>
        </div>
      </div>
      <div>
        <h2>DNS-Anfragen der letzten 24 Stunden</h2>
        <div class="card"><BarChart v-if="stats" :series="stats.series" :bucket="stats.bucket" /><div v-else class="empty">Keine Daten</div></div>
        <h2>Auslastung der IPv4-Netze</h2>
        <div class="table-wrap">
          <table class="list">
            <thead><tr><th>Netz</th><th>Name</th><th>VLAN</th><th style="width:40%">Belegung</th></tr></thead>
            <tbody>
              <tr v-for="n in top" :key="n.id" class="click" @click="$router.push('/ipam/network/' + n.id)">
                <td class="mono">{{ n.cidr }}</td><td>{{ n.name }}</td><td>{{ n.vlan?.vid ?? '' }}</td>
                <td><div class="row"><div class="bar grow" :class="{ warn: n.utilization > 75, crit: n.utilization > 90 }"><i :style="{ width: (n.utilization || 0) + '%' }" /></div><span class="small muted nowrap">{{ n.used }} / {{ n.total }}</span></div></td>
              </tr>
              <tr v-if="!top.length && !loading"><td colspan="4" class="empty">Noch keine Netze angelegt</td></tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>
  </div>
</template>
