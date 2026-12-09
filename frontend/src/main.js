import { createApp } from 'vue'
import { createRouter, createWebHashHistory } from 'vue-router'
import App from './App.vue'
import './theme.css'
import { state, api } from './api.js'

const V = (n) => () => import(`./views/${n}.vue`)
const routes = [
  { path: '/login', component: V('Login'), meta: { public: true } },
  { path: '/', component: V('Dashboard'), meta: { title: 'Übersicht' } },
  { path: '/ipam/:kind(network|block)?/:id?', component: V('AddressSpace'), meta: { title: 'Adressraum' } },
  { path: '/hosts', component: V('Hosts'), meta: { title: 'Hosts' } },
  { path: '/vlans', component: V('Vlans'), meta: { title: 'VLANs' } },
  { path: '/dns/zones', component: V('Zones'), meta: { title: 'DNS-Zonen' } },
  { path: '/dns/zones/:id', component: V('ZoneDetail'), meta: { title: 'DNS-Zone' } },
  { path: '/dns/resolution', component: V('Resolution'), meta: { title: 'Auflösung & Forwarder' } },
  { path: '/dns/blocklists', component: V('Blocklists'), meta: { title: 'Blocklisten' } },
  { path: '/dns/stats', component: V('DnsStats'), meta: { title: 'DNS-Statistik' } },
  { path: '/dhcp/leases', component: V('Leases'), meta: { title: 'DHCP-Leases' } },
  { path: '/pki/certs', component: V('Certificates'), meta: { title: 'Zertifikate' } },
  { path: '/pki/ca', component: V('PkiCa'), meta: { title: 'Zertifizierungsstelle' } },
  { path: '/system/settings', component: V('Settings'), meta: { title: 'Server-Einstellungen' } },
  { path: '/system/tls', redirect: '/system/settings' },
  { path: '/system/services', component: V('Services'), meta: { title: 'Dienste' } },
  { path: '/system/users', component: V('Users'), meta: { title: 'Benutzer' } },
  { path: '/system/tokens', component: V('Tokens'), meta: { title: 'API-Tokens' } },
  { path: '/system/backup', component: V('Backup'), meta: { title: 'Backup & Export' } },
  { path: '/account', component: V('Account'), meta: { title: 'Mein Konto' } },
  { path: '/:p(.*)*', redirect: '/' },
]
const router = createRouter({ history: createWebHashHistory(), routes })
router.beforeEach(async (to) => {
  if (to.meta.public) return true
  if (!state.user) {
    try { state.user = await api('/auth/me') } catch { return '/login' }
  }
  return true
})
router.afterEach((to) => { document.title = (to.meta.title ? to.meta.title + ' – ' : '') + 'Homelab IPAM' })
createApp(App).use(router).mount('#app')
