<script setup>
import { computed, onMounted, onBeforeUnmount, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import Icon from './components/Icon.vue'
import { state, api, post, can } from './api.js'

const route = useRoute()
const router = useRouter()
const nav = [
  { section: 'IPAM' },
  { to: '/', icon: 'gauge', label: 'Übersicht' },
  { to: '/ipam', icon: 'layers', label: 'Adressraum' },
  { to: '/hosts', icon: 'server', label: 'Hosts', count: 'hosts' },
  { to: '/vlans', icon: 'tag', label: 'VLANs', count: 'vlans' },
  { section: 'DNS' },
  { to: '/dns/zones', icon: 'globe', label: 'Zonen', count: 'zones' },
  { to: '/dns/resolution', icon: 'arrows', label: 'Auflösung & Forwarder' },
  { to: '/dns/blocklists', icon: 'shield', label: 'Blocklisten' },
  { to: '/dns/stats', icon: 'chart', label: 'Statistik' },
  { section: 'DHCP' },
  { to: '/dhcp/leases', icon: 'bolt', label: 'Leases', count: 'leases4' },
  { section: 'PKI' },
  { to: '/pki/certs', icon: 'doc', label: 'Zertifikate' },
  { to: '/pki/ca', icon: 'lock', label: 'Zertifizierungsstelle' },
  { section: 'System' },
  { to: '/system/services', icon: 'list', label: 'Dienste' },
  { to: '/system/settings', icon: 'gear', label: 'Server-Einstellungen' },
  { to: '/system/users', icon: 'people', label: 'Benutzer', admin: true },
  { to: '/system/tokens', icon: 'key', label: 'API-Tokens' },
  { to: '/system/backup', icon: 'archive', label: 'Backup & Export', admin: true },
]
const isPublic = computed(() => route.meta.public)
function active(to) {
  if (to === '/') return route.path === '/'
  return route.path === to || route.path.startsWith(to + '/')
}
const initials = computed(() => (state.user?.display_name || state.user?.username || '?').slice(0, 2).toUpperCase())
const roleName = { admin: 'Administrator', editor: 'Bearbeiter', reader: 'Leser' }

let timer
async function refreshStatus() {
  if (!state.user) return
  try { state.status = await api('/system/status') } catch { /* ignore */ }
}
onMounted(() => { refreshStatus(); timer = setInterval(refreshStatus, 15000) })
watch(() => state.user?.id, (v) => { if (v) refreshStatus() })
onBeforeUnmount(() => clearInterval(timer))

const deployState = computed(() => {
  const d = state.status?.deploy
  if (!d) return null
  const bad = Object.entries(d.components || {}).filter(([, v]) => !v.ok)
  return { running: d.running || d.pending, bad }
})
async function logout() {
  await post('/auth/logout')
  state.user = null
  router.push('/login')
}
</script>

<template>
  <router-view v-if="isPublic" />
  <div v-else class="window">
    <aside class="sidebar">
      <div class="brand">
        <div class="brand-mark"><Icon name="network" /></div>
        <div><b>Homelab IPAM</b><span>{{ state.status?.hostname || 'DDI' }}</span></div>
      </div>
      <template v-for="(n, i) in nav" :key="i">
        <div v-if="n.section" class="side-section">{{ n.section }}</div>
        <router-link v-else-if="!n.admin || can.admin()" :to="n.to" class="side-item" :class="{ active: active(n.to) }">
          <Icon :name="n.icon" /> {{ n.label }}
          <span v-if="n.count && state.status?.counts?.[n.count] != null" class="count">{{ state.status.counts[n.count] }}</span>
        </router-link>
      </template>
      <div class="side-status" v-if="deployState">
        <router-link to="/system/services" class="side-item">
          <span class="dot" :class="deployState.running ? 'orange' : deployState.bad.length ? 'red' : 'green live'" style="margin:0 4px" />
          <span v-if="deployState.running">Wird übernommen…</span>
          <span v-else-if="deployState.bad.length">{{ deployState.bad.length }} Fehler beim Deploy</span>
          <span v-else>Konfiguration aktiv</span>
        </router-link>
      </div>
      <div class="side-foot">
        <router-link to="/account" class="row grow" style="color:inherit;text-decoration:none">
          <div class="avatar">{{ initials }}</div>
          <div><div style="font-size:13px;line-height:16px;font-weight:500">{{ state.user?.display_name }}</div>
            <div class="faint small">{{ roleName[state.user?.role] }}</div></div>
        </router-link>
        <button class="btn plain icon" title="Abmelden" @click="logout"><Icon name="logout" /></button>
      </div>
    </aside>
    <main class="main"><router-view :key="route.matched[0]?.path" /></main>
  </div>
  <div class="toasts">
    <div v-for="t in state.toasts" :key="t.id" class="toast">
      <Icon :name="t.kind === 'error' ? 'warning' : 'check'" :style="{ width: '16px', height: '16px', marginTop: '2px', color: t.kind === 'error' ? 'var(--red)' : 'var(--green)', flex: 'none' }" />
      <div><b>{{ t.title }}</b><span class="muted" style="white-space:pre-wrap">{{ t.text }}</span></div>
    </div>
  </div>
</template>
