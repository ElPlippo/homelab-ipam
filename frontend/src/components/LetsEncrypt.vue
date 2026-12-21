<script setup>
import { ref, computed, onMounted } from 'vue'
import Toggle from './Toggle.vue'
import { get, put, toast, can } from '../api.js'

const cur = ref(null), edit = ref(null), token = ref(''), terms = ref(''), busy = ref(false)
function apply(c) { cur.value = c; edit.value = { provider: c.provider, env: c.env, terms: c.terms }; token.value = '' }
onMounted(async () => {
  apply(await get('/pki/le/settings'))
  terms.value = (await get('/pki/le/terms').catch(() => null))?.url || 'https://letsencrypt.org/repository/'
})
const dirty = computed(() => cur.value && (token.value.trim() || ['provider', 'env', 'terms'].some(k => edit.value[k] !== cur.value[k])))
async function save(extra = {}) {
  busy.value = true
  try {
    const body = { ...edit.value, ...extra }
    if (token.value.trim() && !('token' in extra)) body.token = token.value.trim()
    apply(await put('/pki/le/settings', body)); toast('Gespeichert')
  } catch (e) { toast('Fehler', e.message, 'error') } finally { busy.value = false }
}
</script>
<template>
  <template v-if="cur">
    <div class="le-head">
      <h2>Let's Encrypt</h2>
      <button v-if="can.admin()" class="btn" :class="{ primary: dirty }" :disabled="!dirty || busy" @click="save()">Let's Encrypt speichern</button>
    </div>
    <div class="group">
      <div class="group-row"><div class="label">Status<small>Öffentlich vertrauenswürdige Zertifikate, auch Wildcards. Geprüft wird über einen TXT-Eintrag im öffentlichen DNS.</small></div>
        <span class="badge" :class="cur.ready ? 'green' : ''">{{ cur.ready ? 'eingerichtet' : 'nicht eingerichtet' }}</span>
        <router-link v-if="cur.ready" to="/pki/certs" class="small">Zertifikat bestellen</router-link></div>
      <div class="group-row"><div class="label">DNS-Anbieter<small>dort muss die öffentliche Zone der Domain liegen</small></div>
        <select class="input" v-model="edit.provider" :disabled="!can.admin()" style="width:260px"><option v-for="(l, k) in cur.providers" :key="k" :value="k">{{ l }}</option></select></div>
      <div class="group-row"><div class="label">API-Token<small>im do.de-Kundenkonto unter Domains › Einstellungen › Let's Encrypt API-Token</small></div>
        <button v-if="cur.token_set && can.admin()" type="button" class="btn plain" :disabled="busy" @click="save({ token: '' })">Entfernen</button>
        <input class="input mono" type="password" v-model="token" autocomplete="new-password" :disabled="!can.admin()" style="width:260px"
          :placeholder="cur.token_set ? 'hinterlegt' : 'Token einfügen'" aria-label="API-Token"></div>
      <div class="group-row"><div class="label">Umgebung<small>Testzertifikate werden von Browsern nicht akzeptiert, zählen aber nicht gegen die Limits von Let's Encrypt. Gilt für neue Bestellungen.</small></div>
        <select class="input" v-model="edit.env" :disabled="!can.admin()" style="width:260px"><option value="staging">Test (Staging)</option><option value="production">Produktiv</option></select></div>
      <div class="group-row"><div class="label">Nutzungsbedingungen akzeptieren<small><a :href="terms" target="_blank" rel="noopener">Subscriber Agreement von Let's Encrypt</a></small></div>
        <Toggle v-model="edit.terms" :disabled="!can.admin()" /></div>
    </div>
    <p class="hint" style="margin-top:8px">Der Token wird nach dem Speichern nicht mehr angezeigt. Er liegt in der Datenbank des IPAM und damit auch in den Backups. Ausgestellte Namen werden in öffentlichen Protokollen (Certificate Transparency) sichtbar; bei einem Wildcard steht dort nur „*.domain“.</p>
  </template>
</template>
<style scoped>
.le-head { display: flex; align-items: center; gap: 8px; margin: 32px 0 12px; }
.le-head h2 { margin: 0 auto 0 0; }
</style>
