<script setup>
import { ref, nextTick } from 'vue'
import { useRouter } from 'vue-router'
import Icon from '../components/Icon.vue'
import { state, post } from '../api.js'

const router = useRouter()
const username = ref(''), password = ref(''), totp = ref('')
const needTotp = ref(false), error = ref(''), busy = ref(false)
const totpEl = ref(null)

async function submit() {
  error.value = ''; busy.value = true
  try {
    const r = await post('/auth/login', { username: username.value, password: password.value, totp: totp.value })
    if (r.totp_required) { needTotp.value = true; await nextTick(); totpEl.value?.focus(); return }
    state.user = r.user
    router.push('/')
  } catch (e) { error.value = e.message } finally { busy.value = false }
}
</script>
<template>
  <div class="login-wrap">
    <form class="login stack" @submit.prevent="submit">
      <div class="brand-mark"><Icon name="network" /></div>
      <div style="margin-bottom:8px"><h1 style="font-size:20px;line-height:28px">Homelab IPAM</h1><div class="muted">Anmelden für DNS, DHCP und Adressverwaltung</div></div>
      <template v-if="!needTotp">
        <input class="input lg" v-model="username" placeholder="Benutzername" autocomplete="username" autofocus>
        <input class="input" type="password" v-model="password" placeholder="Passwort" autocomplete="current-password">
      </template>
      <template v-else>
        <div class="muted small">Bitte den Code aus deiner Authenticator-App eingeben.</div>
        <input ref="totpEl" class="input mono" v-model="totp" placeholder="123456" inputmode="numeric" autocomplete="one-time-code" style="height:40px;text-align:center;font-size:18px;letter-spacing:.3em">
      </template>
      <div v-if="error" class="error-box">{{ error }}</div>
      <button class="btn primary lg" :disabled="busy" style="justify-content:center;margin-top:4px">{{ busy ? 'Anmelden…' : 'Anmelden' }}</button>
      <a href="/api/ca.crt" class="small" style="text-align:center">CA-Zertifikat herunterladen</a>
    </form>
  </div>
</template>
